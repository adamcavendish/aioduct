use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use atomic_waker::AtomicWaker;
use hyper::rt::{Read, ReadBuf, Write};
use parking_lot::Mutex;

use crate::checksum::ipv4_header_checksum;
use crate::device::{
    MacAddr, OffloadCaps, PacketDevice, RxFrameMeta, RxPacket, TxFrameMeta, TxPacket,
};
use crate::error::AioductDpdkNetError;
use crate::sim::{LinkProfile, SimNetwork, SimPacketDevice, SimStats};
use crate::stack::{NetConfig, NetStack};
use crate::tcp::rtx::{AckInput, RecordFin, RetransmitQueue};
use crate::tcp::seq::SeqNum;
use crate::tcp::{
    CongestionControl, Cubic, DctcpConfig, DpdkTcpConnect, DpdkTcpListener, DpdkTcpStream,
    EcnAckFeedback, EcnMode, SwiftConfig, TcpConfig, TcpPortEvent, TcpState, TcpTuple,
};
use crate::wire::{
    ETHERTYPE_IPV4, EcnCodepoint, EtherFrame, ICMP_CODE_FRAG_NEEDED, ICMP_TYPE_DEST_UNREACH,
    IP_PROTO_ICMP, IP_PROTO_TCP, Ipv4Packet, TCP_ACK, TCP_CWR, TCP_ECE, TCP_FIN, TCP_RST, TCP_SYN,
    TcpFrameParams, TcpOptions, TcpSegment, build_tcp_frame,
};

fn noop_cx() -> Context<'static> {
    Context::from_waker(Waker::noop())
}

fn poll_stream_write(stream: &mut DpdkTcpStream, data: &[u8]) -> io::Result<Option<usize>> {
    let mut cx = noop_cx();
    match Pin::new(stream).poll_write(&mut cx, data) {
        Poll::Ready(Ok(n)) => Ok(Some(n)),
        Poll::Ready(Err(e)) => Err(e),
        Poll::Pending => Ok(None),
    }
}

fn poll_stream_shutdown(stream: &mut DpdkTcpStream) -> io::Result<bool> {
    let mut cx = noop_cx();
    match Pin::new(stream).poll_shutdown(&mut cx) {
        Poll::Ready(Ok(())) => Ok(true),
        Poll::Ready(Err(e)) => Err(e),
        Poll::Pending => Ok(false),
    }
}

fn poll_stream_read(stream: &mut DpdkTcpStream, out: &mut Vec<u8>) -> io::Result<Option<usize>> {
    let mut cx = noop_cx();
    let mut tmp = [0u8; 4096];
    let mut buf = ReadBuf::new(&mut tmp);
    match Pin::new(stream).poll_read(&mut cx, buf.unfilled()) {
        Poll::Ready(Ok(())) => {
            let filled = buf.filled();
            out.extend_from_slice(filled);
            Ok(Some(filled.len()))
        }
        Poll::Ready(Err(e)) => Err(e),
        Poll::Pending => Ok(None),
    }
}

fn poll_connect(fut: &mut DpdkTcpConnect) -> io::Result<Option<DpdkTcpStream>> {
    let mut cx = noop_cx();
    match Pin::new(fut).poll(&mut cx) {
        Poll::Ready(Ok(s)) => Ok(Some(s)),
        Poll::Ready(Err(e)) => Err(e),
        Poll::Pending => Ok(None),
    }
}

fn poll_accept(listener: &DpdkTcpListener) -> io::Result<Option<(DpdkTcpStream, SocketAddrV4)>> {
    let mut cx = noop_cx();
    match listener.poll_accept(&mut cx) {
        Poll::Ready(Ok(v)) => Ok(Some(v)),
        Poll::Ready(Err(e)) => Err(e),
        Poll::Pending => Ok(None),
    }
}

fn build_pair(
    profile: LinkProfile,
    client_cfg_fn: impl FnOnce(&mut NetConfig),
    server_cfg_fn: impl FnOnce(&mut NetConfig),
) -> (
    SimNetwork,
    NetStack<SimPacketDevice>,
    NetStack<SimPacketDevice>,
    Ipv4Addr,
    Ipv4Addr,
) {
    let net = SimNetwork::new(profile);
    let ip1 = Ipv4Addr::new(10, 42, 0, 1);
    let ip2 = Ipv4Addr::new(10, 42, 0, 2);
    let dev1 = net.attach_port(
        MacAddr::new([0x02, 0, 0, 0, 0, 1]),
        Arc::new(AtomicWaker::new()),
    );
    let dev2 = net.attach_port(
        MacAddr::new([0x02, 0, 0, 0, 0, 2]),
        Arc::new(AtomicWaker::new()),
    );

    let mut cfg1 = NetConfig::new(ip1, 24, ip1);
    let mut cfg2 = NetConfig::new(ip2, 24, ip2);
    client_cfg_fn(&mut cfg1);
    server_cfg_fn(&mut cfg2);

    let s1 = NetStack::new(dev1, cfg1).unwrap();
    let s2 = NetStack::new(dev2, cfg2).unwrap();
    (net, s1, s2, ip1, ip2)
}

fn step_pair(
    net: &SimNetwork,
    s1: &mut NetStack<SimPacketDevice>,
    s2: &mut NetStack<SimPacketDevice>,
    now_ns: u64,
) {
    net.advance(now_ns);
    s1.poll_once(now_ns);
    net.advance(now_ns);
    s2.poll_once(now_ns);
    net.advance(now_ns);
    s1.poll_once(now_ns);
}

fn handshake_pair(
    net: &SimNetwork,
    client_stack: &mut NetStack<SimPacketDevice>,
    server_stack: &mut NetStack<SimPacketDevice>,
    listener: &DpdkTcpListener,
    connect_fut: &mut DpdkTcpConnect,
    now_ns: &mut u64,
    timing: (u64, usize),
) -> (DpdkTcpStream, DpdkTcpStream, SocketAddrV4) {
    let (step_ns, max_iters) = timing;
    let mut c_stream = None;
    let mut s_accepted = None;
    for _ in 0..max_iters {
        *now_ns += step_ns;
        step_pair(net, client_stack, server_stack, *now_ns);
        if c_stream.is_none() {
            c_stream = poll_connect(connect_fut).unwrap();
        }
        if s_accepted.is_none() {
            s_accepted = poll_accept(listener).unwrap();
        }
        if c_stream.is_some() && s_accepted.is_some() {
            break;
        }
    }
    let c = c_stream.expect("client handshake completed");
    let (s, peer) = s_accepted.expect("server accepted connection");
    (c, s, peer)
}

//= references/rfc/rfc9293.txt#section-3.3.2
//= type=test
//# The states are: LISTEN, SYN-SENT, SYN-RECEIVED,
//# ESTABLISHED, FIN-WAIT-1, FIN-WAIT-2, CLOSE-WAIT, CLOSING, LAST-ACK,
//# TIME-WAIT, and the fictional state CLOSED.
//
//= references/rfc/rfc9293.txt#section-3.6.1
//= type=test
//# When a connection is closed actively, it MUST linger in the TIME-WAIT
//# state for a time 2xMSL (Maximum Segment Lifetime) (MUST-13).
//
//= references/rfc/rfc9293.txt#section-3.8.6.3
//= type=test
//# A TCP endpoint SHOULD implement a delayed ACK (SHLD-18), but an ACK
//# should not be excessively delayed; in particular, the delay MUST be
//# less than 0.5 seconds (MUST-40).
//
//= references/rfc/rfc9293.txt#section-3.8.6.3
//= type=test
//# An ACK SHOULD be generated for at
//# least every second full-sized segment or 2*RMSS bytes of new data
//
//= references/rfc/rfc6928.txt#section-2
//= type=test
//# Neither the SYN/ACK nor its ACK in the
//# three-way handshake should increase the initial window size.
#[test]
fn tcp_cold_arp_handshake_streaming_and_graceful_four_way_close() {
    let (net, mut client_stack, mut server_stack, ip_c, ip_s) = build_pair(
        LinkProfile::default().with_latency_ns(100_000),
        |c| c.tcp.time_wait_ns = 5_000_000,
        |s| s.tcp.time_wait_ns = 5_000_000,
    );

    let listener = server_stack.listen_tcp(Some(8080)).unwrap();
    assert_eq!(server_stack.active_tcp_listeners(), vec![8080]);

    let mut connect_fut = client_stack
        .connect_tcp(SocketAddrV4::new(ip_s, 8080), Some(40001))
        .unwrap();
    let client_tuple = TcpTuple {
        local_port: 40001,
        remote: SocketAddrV4::new(ip_s, 8080),
    };
    let server_tuple = TcpTuple {
        local_port: 8080,
        remote: SocketAddrV4::new(ip_c, 40001),
    };

    // Cold ARP should resolve and complete 3-way handshake well under 10 ms (no 1s SYN RTO).
    let mut now_ns = 0u64;
    let (mut c_stream, mut s_stream, peer) = handshake_pair(
        &net,
        &mut client_stack,
        &mut server_stack,
        &listener,
        &mut connect_fut,
        &mut now_ns,
        (200_000, 40),
    );
    assert_eq!(peer, SocketAddrV4::new(ip_c, 40001));
    assert!(now_ns < 10_000_000, "cold-ARP handshake took {now_ns} ns");
    assert_eq!(
        client_stack.tcp_state(client_tuple),
        Some(TcpState::Established)
    );
    assert_eq!(
        server_stack.tcp_state(server_tuple),
        Some(TcpState::Established)
    );

    // Bidirectional 16 KiB streaming.
    let c_payload: Vec<u8> = (0..16_384).map(|i| ((i * 31) % 251) as u8).collect();
    let s_payload: Vec<u8> = (0..16_384).map(|i| ((i * 17 + 7) % 241) as u8).collect();
    let mut c_sent = 0usize;
    let mut s_sent = 0usize;
    let mut c_recv = Vec::new();
    let mut s_recv = Vec::new();

    for _ in 0..200 {
        if c_sent < c_payload.len()
            && let Some(n) = poll_stream_write(&mut c_stream, &c_payload[c_sent..]).unwrap()
        {
            c_sent += n;
        }
        if s_sent < s_payload.len()
            && let Some(n) = poll_stream_write(&mut s_stream, &s_payload[s_sent..]).unwrap()
        {
            s_sent += n;
        }
        now_ns += 200_000;
        step_pair(&net, &mut client_stack, &mut server_stack, now_ns);
        let _ = poll_stream_read(&mut c_stream, &mut c_recv).unwrap();
        let _ = poll_stream_read(&mut s_stream, &mut s_recv).unwrap();
        if c_recv.len() == s_payload.len() && s_recv.len() == c_payload.len() {
            break;
        }
    }
    assert_eq!(s_recv, c_payload);
    assert_eq!(c_recv, s_payload);

    // Graceful 4-way close: client initiates FIN, server observes EOF then sends FIN.
    assert!(poll_stream_shutdown(&mut c_stream).unwrap());
    let mut server_saw_eof = false;
    for _ in 0..30 {
        now_ns += 200_000;
        step_pair(&net, &mut client_stack, &mut server_stack, now_ns);
        if let Some(0) = poll_stream_read(&mut s_stream, &mut s_recv).unwrap() {
            server_saw_eof = true;
            break;
        }
    }
    assert!(server_saw_eof);
    now_ns += 200_000;
    step_pair(&net, &mut client_stack, &mut server_stack, now_ns);
    assert_eq!(
        client_stack.tcp_state(client_tuple),
        Some(TcpState::FinWait2)
    );
    assert_eq!(
        server_stack.tcp_state(server_tuple),
        Some(TcpState::CloseWait)
    );

    assert!(poll_stream_shutdown(&mut s_stream).unwrap());
    let mut client_saw_eof = false;
    for _ in 0..30 {
        now_ns += 200_000;
        step_pair(&net, &mut client_stack, &mut server_stack, now_ns);
        if let Some(0) = poll_stream_read(&mut c_stream, &mut c_recv).unwrap() {
            client_saw_eof = true;
            break;
        }
    }
    assert!(client_saw_eof);
    now_ns += 200_000;
    step_pair(&net, &mut client_stack, &mut server_stack, now_ns);
    assert_eq!(
        client_stack.tcp_state(client_tuple),
        Some(TcpState::TimeWait)
    );
    assert_eq!(server_stack.tcp_state(server_tuple), None);

    // Advance past 2MSL TIME_WAIT expiry and verify cleanup via TimerWheel.
    now_ns += 10_000_000;
    step_pair(&net, &mut client_stack, &mut server_stack, now_ns);
    assert_eq!(client_stack.tcp_state(client_tuple), None);
}

//= references/rfc/rfc9293.txt#section-3.8.6.1
//= type=test
//# Probing of zero (offered) windows MUST be supported (MUST-36).
//
//= references/rfc/rfc9293.txt#section-3.8.6.1
//= type=test
//# When the receiving TCP peer has a zero window and a segment arrives,
//# it must still send an acknowledgment showing its next expected
//# sequence number and current window (zero).
//
//= references/rfc/rfc9293.txt#section-3.8.6.1
//= type=test
//# and SHOULD increase exponentially the interval
//# between successive probes (SHLD-30).
//
//= references/rfc/rfc9293.txt#section-3.8.6.2.1
//= type=test
//# A TCP implementation MUST include a SWS avoidance algorithm in the
//# sender (MUST-38).
#[test]
fn tcp_zero_window_pause_window_update_and_persist_probe_recovery() {
    let (net, mut client_stack, mut server_stack, _ip_c, ip_s) = build_pair(
        LinkProfile::default().with_latency_ns(100_000),
        |_| {},
        |s| {
            // Tiny 8 KiB receive buffer to trigger zero-window immediately.
            s.tcp.rx_buffer_bytes = 8 * 1024;
        },
    );

    let listener = server_stack.listen_tcp(Some(9000)).unwrap();
    let mut connect_fut = client_stack
        .connect_tcp(SocketAddrV4::new(ip_s, 9000), None)
        .unwrap();

    let mut now_ns = 0u64;
    let (mut c_stream, mut s_stream, _) = handshake_pair(
        &net,
        &mut client_stack,
        &mut server_stack,
        &listener,
        &mut connect_fut,
        &mut now_ns,
        (200_000, 40),
    );

    // Push 32 KiB without reading on server -> server RX buffer fills and advertises window 0.
    let payload: Vec<u8> = (0..32_768).map(|i| (i % 239) as u8).collect();
    let mut sent = 0usize;
    for _ in 0..60 {
        if sent < payload.len()
            && let Some(n) = poll_stream_write(&mut c_stream, &payload[sent..]).unwrap()
        {
            sent += n;
        }
        now_ns += 500_000;
        step_pair(&net, &mut client_stack, &mut server_stack, now_ns);
    }
    assert_eq!(sent, payload.len());

    // Now server drains and resumes reading -> window update ACK (or Persist ZWP) unblocks sender.
    let mut received = Vec::new();
    for _ in 0..300 {
        while let Some(n) = poll_stream_read(&mut s_stream, &mut received).unwrap() {
            if n == 0 {
                break;
            }
        }
        now_ns += 1_000_000;
        step_pair(&net, &mut client_stack, &mut server_stack, now_ns);
        if received.len() == payload.len() {
            break;
        }
    }
    assert_eq!(received, payload);

    // Part B: Verify Persist ZWP timer recovers even if the window-update ACK is lost!
    let payload2: Vec<u8> = (0..24_576).map(|i| ((i * 7 + 3) % 251) as u8).collect();
    let mut sent2 = 0usize;
    for _ in 0..40 {
        if sent2 < payload2.len()
            && let Some(n) = poll_stream_write(&mut c_stream, &payload2[sent2..]).unwrap()
        {
            sent2 += n;
        }
        now_ns += 500_000;
        step_pair(&net, &mut client_stack, &mut server_stack, now_ns);
    }
    assert_eq!(sent2, payload2.len());

    // Drop the immediate window-update ACK by injecting 100% loss while server drains its buffer,
    // then restore 0% loss and advance past the 100 ms Persist timer.
    net.set_profile(LinkProfile {
        latency_ns: 100_000,
        loss_ppm: 1_000_000,
        ..LinkProfile::default()
    });
    let mut received2 = Vec::new();
    while let Some(n) = poll_stream_read(&mut s_stream, &mut received2).unwrap() {
        if n == 0 {
            break;
        }
    }
    now_ns += 500_000;
    step_pair(&net, &mut client_stack, &mut server_stack, now_ns);

    net.set_profile(LinkProfile::default().with_latency_ns(100_000));
    for _ in 0..300 {
        while let Some(n) = poll_stream_read(&mut s_stream, &mut received2).unwrap() {
            if n == 0 {
                break;
            }
        }
        now_ns += 2_000_000;
        step_pair(&net, &mut client_stack, &mut server_stack, now_ns);
        if received2.len() == payload2.len() {
            break;
        }
    }
    assert_eq!(received2, payload2);
}

#[test]
fn tcp_strict_write_half_close_preserves_inbound_stream() {
    let (net, mut client_stack, mut server_stack, _ip_c, ip_s) = build_pair(
        LinkProfile::default().with_latency_ns(100_000),
        |_| {},
        |_| {},
    );
    let listener = server_stack.listen_tcp(Some(8081)).unwrap();
    let mut connect_fut = client_stack
        .connect_tcp(SocketAddrV4::new(ip_s, 8081), None)
        .unwrap();

    let mut now_ns = 0u64;
    let (mut c_stream, mut s_stream, _) = handshake_pair(
        &net,
        &mut client_stack,
        &mut server_stack,
        &listener,
        &mut connect_fut,
        &mut now_ns,
        (200_000, 40),
    );

    // Client sends request and immediately half-closes write side (`SHUT_WR`).
    let req = vec![0xABu8; 4096];
    assert_eq!(poll_stream_write(&mut c_stream, &req).unwrap(), Some(4096));
    assert!(poll_stream_shutdown(&mut c_stream).unwrap());
    let err = poll_stream_write(&mut c_stream, b"extra").unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);

    // Server reads entire request + EOF.
    let mut s_got = Vec::new();
    let mut s_eof = false;
    for _ in 0..60 {
        now_ns += 200_000;
        step_pair(&net, &mut client_stack, &mut server_stack, now_ns);
        while let Some(n) = poll_stream_read(&mut s_stream, &mut s_got).unwrap() {
            if n == 0 {
                s_eof = true;
                break;
            }
        }
        if s_eof {
            break;
        }
    }
    assert!(s_eof);
    assert_eq!(s_got, req);

    // Server writes 24 KiB response while client is in FIN_WAIT_2, then closes.
    let resp: Vec<u8> = (0..24_576).map(|i| ((i * 13 + 5) % 251) as u8).collect();
    let mut resp_sent = 0usize;
    let mut c_got = Vec::new();
    let mut c_eof = false;
    let mut s_closed = false;
    for _ in 0..200 {
        if resp_sent < resp.len()
            && let Some(n) = poll_stream_write(&mut s_stream, &resp[resp_sent..]).unwrap()
        {
            resp_sent += n;
        } else if resp_sent == resp.len() && !s_closed {
            s_closed = poll_stream_shutdown(&mut s_stream).unwrap();
        }
        now_ns += 200_000;
        step_pair(&net, &mut client_stack, &mut server_stack, now_ns);
        while let Some(n) = poll_stream_read(&mut c_stream, &mut c_got).unwrap() {
            if n == 0 {
                c_eof = true;
                break;
            }
        }
        if c_eof {
            break;
        }
    }
    assert!(c_eof);
    assert_eq!(c_got, resp);
}

#[test]
fn tcp_recovers_from_loss_reordering_and_duplication_with_and_without_tso() {
    let tso_caps = OffloadCaps {
        rx_ipv4_cksum: true,
        tx_ipv4_cksum: true,
        rx_tcp_cksum: true,
        tx_tcp_cksum: true,
        tx_tcp_tso: true,
        max_tso_payload: 32 * 1024,
        ..OffloadCaps::default()
    };

    for (label, caps) in [("sw-seg", OffloadCaps::default()), ("hw-tso", tso_caps)] {
        let profile = LinkProfile::default()
            .with_latency_ns(200_000)
            .with_loss_ppm(50_000)
            .with_reorder_ppm(50_000)
            .with_duplicate_ppm(20_000)
            .with_seed(0x5EED_7C90)
            .with_offloads(caps);
        let (net, mut client_stack, mut server_stack, _ip_c, ip_s) =
            build_pair(profile, |_| {}, |_| {});

        let listener = server_stack.listen_tcp(Some(7000)).unwrap();
        let mut connect_fut = client_stack
            .connect_tcp(SocketAddrV4::new(ip_s, 7000), None)
            .unwrap();

        let mut now_ns = 0u64;
        let (mut c_stream, mut s_stream, _) = handshake_pair(
            &net,
            &mut client_stack,
            &mut server_stack,
            &listener,
            &mut connect_fut,
            &mut now_ns,
            (1_000_000, 2000),
        );

        let payload: Vec<u8> = (0..65_536).map(|i| ((i * 29 + 11) % 251) as u8).collect();
        let mut sent = 0usize;
        let mut received = Vec::with_capacity(payload.len());
        for _ in 0..4000 {
            if sent < payload.len()
                && let Some(n) = poll_stream_write(&mut c_stream, &payload[sent..]).unwrap()
            {
                sent += n;
            }
            now_ns += 1_000_000;
            step_pair(&net, &mut client_stack, &mut server_stack, now_ns);
            while let Some(n) = poll_stream_read(&mut s_stream, &mut received).unwrap() {
                if n == 0 {
                    break;
                }
            }
            if received.len() == payload.len() {
                break;
            }
        }
        assert_eq!(
            received.len(),
            payload.len(),
            "{label}: only received {}/{} bytes under impairment",
            received.len(),
            payload.len()
        );
        assert_eq!(received, payload, "{label}: payload mismatch");
    }
}

#[test]
fn tcp_icmp_frag_needed_clamps_pmtu_and_ignores_forged_quotes() {
    //= references/rfc/rfc1191.txt#section-3
    //= type=test
    //# Hosts MUST be able to deal with Datagram Too Big messages that do not
    //# include the next-hop MTU, since it is not feasible to upgrade all the
    //# routers in the Internet in any finite time.  A Datagram Too Big
    //# message from an unmodified router can be recognized by the presence
    //# of a zero in the (newly-defined) Next-Hop MTU field.
    //= references/rfc/rfc1191.txt#section-6.4
    //= type=test
    //# A TCP implementation must also store the MSS value received from its
    //# peer (which defaults to 536), and not send any segment larger than
    //# this MSS, regardless of the PMTU.
    //= references/rfc/rfc1191.txt#section-6.4
    //= type=test
    //# The
    //# datagram size used in the retransmission should, of course, be no
    //# larger than the new PMTU.
    let (net, mut client_stack, mut server_stack, ip_c, ip_s) = build_pair(
        LinkProfile::default().with_latency_ns(100_000),
        |_| {},
        |_| {},
    );
    let mac_c = client_stack.device().mac_addr();
    let mac_r = MacAddr::new([0x02, 0, 0, 0, 0, 99]);
    let mut router_dev = net.attach_port(mac_r, Arc::new(AtomicWaker::new()));
    let listener = server_stack.listen_tcp(Some(8082)).unwrap();
    let mut connect_fut = client_stack
        .connect_tcp(SocketAddrV4::new(ip_s, 8082), Some(42000))
        .unwrap();
    let client_tuple = TcpTuple {
        local_port: 42000,
        remote: SocketAddrV4::new(ip_s, 8082),
    };

    let mut now_ns = 0u64;
    let (mut c_stream, mut s_stream, _) = handshake_pair(
        &net,
        &mut client_stack,
        &mut server_stack,
        &listener,
        &mut connect_fut,
        &mut now_ns,
        (200_000, 40),
    );

    let chunk1 = vec![0x55u8; 4096];
    assert_eq!(
        poll_stream_write(&mut c_stream, &chunk1).unwrap(),
        Some(4096)
    );
    now_ns += 50_000;
    client_stack.poll_once(now_ns);
    let (orig_mss, in_flight_una) = client_stack.tcp_mss_and_una(client_tuple).unwrap();
    assert_eq!(orig_mss, 1460);

    let build_icmp_ptb = |quoted_seq: u32, next_hop_mtu: u16| -> TxPacket {
        let mut quoted_ip = [0u8; 28];
        quoted_ip[0] = 0x45;
        quoted_ip[2..4].copy_from_slice(&1500u16.to_be_bytes());
        quoted_ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        quoted_ip[8] = 64;
        quoted_ip[9] = IP_PROTO_TCP;
        quoted_ip[12..16].copy_from_slice(&ip_c.octets());
        quoted_ip[16..20].copy_from_slice(&ip_s.octets());
        let qck = ipv4_header_checksum(&quoted_ip[..20]);
        quoted_ip[10..12].copy_from_slice(&qck.to_be_bytes());
        quoted_ip[20..22].copy_from_slice(&42000u16.to_be_bytes());
        quoted_ip[22..24].copy_from_slice(&8082u16.to_be_bytes());
        quoted_ip[24..28].copy_from_slice(&quoted_seq.to_be_bytes());

        let mut icmp = vec![0u8; 8 + quoted_ip.len()];
        icmp[0] = ICMP_TYPE_DEST_UNREACH;
        icmp[1] = ICMP_CODE_FRAG_NEEDED;
        icmp[6..8].copy_from_slice(&next_hop_mtu.to_be_bytes());
        icmp[8..].copy_from_slice(&quoted_ip);
        let ick = ipv4_header_checksum(&icmp);
        icmp[2..4].copy_from_slice(&ick.to_be_bytes());

        let mut frame = vec![0u8; 14 + 20 + icmp.len()];
        frame[0..6].copy_from_slice(mac_c.as_bytes());
        frame[6..12].copy_from_slice(mac_r.as_bytes());
        frame[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        let ip_len = (20 + icmp.len()) as u16;
        let ip = &mut frame[14..34];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&ip_len.to_be_bytes());
        ip[8] = 64;
        ip[9] = IP_PROTO_ICMP;
        ip[12..16].copy_from_slice(&Ipv4Addr::new(10, 42, 0, 254).octets());
        ip[16..20].copy_from_slice(&ip_c.octets());
        let ip_ck = ipv4_header_checksum(ip);
        ip[10..12].copy_from_slice(&ip_ck.to_be_bytes());
        frame[34..].copy_from_slice(&icmp);
        TxPacket {
            data: frame,
            meta: TxFrameMeta::default(),
        }
    };

    // 1. Forged PTB with out-of-window sequence number must be ignored.
    router_dev.tx_burst(&mut vec![build_icmp_ptb(
        in_flight_una.wrapping_add(0x4000_0000),
        600,
    )]);
    now_ns += 200_000;
    net.advance(now_ns);
    client_stack.poll_once(now_ns);
    assert_eq!(
        client_stack.tcp_mss_and_una(client_tuple).unwrap().0,
        orig_mss
    );

    // 2. Valid RFC 1191 PTB quoting in-flight seq clamps eff_mss to 1280 - 40 = 1240.
    router_dev.tx_burst(&mut vec![build_icmp_ptb(in_flight_una, 1280)]);
    now_ns += 200_000;
    net.advance(now_ns);
    client_stack.poll_once(now_ns);
    assert_eq!(client_stack.tcp_mss_and_una(client_tuple).unwrap().0, 1240);

    // 2b. Higher-MTU PTB must not raise eff_mss back above 1240.
    router_dev.tx_burst(&mut vec![build_icmp_ptb(in_flight_una, 1400)]);
    now_ns += 200_000;
    net.advance(now_ns);
    client_stack.poll_once(now_ns);
    assert_eq!(client_stack.tcp_mss_and_una(client_tuple).unwrap().0, 1240);

    let mut got = Vec::new();
    for _ in 0..40 {
        now_ns += 200_000;
        step_pair(&net, &mut client_stack, &mut server_stack, now_ns);
        let _ = poll_stream_read(&mut s_stream, &mut got).unwrap();
        if got.len() == chunk1.len() {
            break;
        }
    }
    assert_eq!(got, chunk1);

    let chunk2 = vec![0x77u8; 4096];
    assert_eq!(
        poll_stream_write(&mut c_stream, &chunk2).unwrap(),
        Some(4096)
    );
    let mut got2 = Vec::new();
    for _ in 0..60 {
        now_ns += 200_000;
        step_pair(&net, &mut client_stack, &mut server_stack, now_ns);
        let _ = poll_stream_read(&mut s_stream, &mut got2).unwrap();
        if got2.len() == chunk2.len() {
            break;
        }
    }
    assert_eq!(got2, chunk2);

    // 3. Old-style RFC 1191 §3 / §5 PTB with Next-Hop MTU == 0 falls back to 576 (MSS 536).
    for _ in 0..4 {
        now_ns += 200_000;
        step_pair(&net, &mut client_stack, &mut server_stack, now_ns);
    }
    let chunk3 = vec![0x99u8; 2048];
    assert_eq!(
        poll_stream_write(&mut c_stream, &chunk3).unwrap(),
        Some(2048)
    );
    now_ns += 50_000;
    client_stack.poll_once(now_ns);
    let (_, in_flight_una3) = client_stack.tcp_mss_and_una(client_tuple).unwrap();
    router_dev.tx_burst(&mut vec![build_icmp_ptb(in_flight_una3, 0)]);
    now_ns += 200_000;
    net.advance(now_ns);
    client_stack.poll_once(now_ns);
    assert_eq!(client_stack.tcp_mss_and_una(client_tuple).unwrap().0, 536);

    let mut got3 = Vec::new();
    for _ in 0..80 {
        now_ns += 200_000;
        step_pair(&net, &mut client_stack, &mut server_stack, now_ns);
        let _ = poll_stream_read(&mut s_stream, &mut got3).unwrap();
        if got3.len() == chunk3.len() {
            break;
        }
    }
    assert_eq!(got3, chunk3);
}

//= references/rfc/rfc9293.txt#section-3.10.7.3
//= type=test
//# If the ACK was acceptable, then signal to the user "error:
//# connection reset", drop the segment, enter CLOSED state,
//# delete TCB, and return.  Otherwise (no ACK), drop the
//# segment and return.
//
//= references/rfc/rfc5961.txt#section-3.2
//= type=test
//# In the SYN-SENT state (a RST received in response to an initial SYN),
//# the RST is acceptable if the ACK field acknowledges the SYN.  In all
//# other cases the receiver MUST silently discard the segment.
#[test]
fn tcp_connection_refused_connect_cancel_and_worker_shutdown() {
    let (net, mut client_stack, mut server_stack, _ip_c, ip_s) = build_pair(
        LinkProfile::default().with_latency_ns(100_000),
        |_| {},
        |_| {},
    );

    // 1. Connecting to a port with no listener fails with ConnectionRefused via RST|ACK.
    let mut refused_fut = client_stack
        .connect_tcp(SocketAddrV4::new(ip_s, 9999), Some(41001))
        .unwrap();
    let mut now_ns = 0u64;
    let mut connect_err = None;
    for _ in 0..40 {
        now_ns += 200_000;
        step_pair(&net, &mut client_stack, &mut server_stack, now_ns);
        match poll_connect(&mut refused_fut) {
            Err(e) => {
                connect_err = Some(e.kind());
                break;
            }
            Ok(Some(_)) => panic!("unexpected connection to closed port"),
            Ok(None) => {}
        }
    }
    assert_eq!(connect_err, Some(io::ErrorKind::ConnectionRefused));
    assert!(client_stack.active_tcp_connections().is_empty());

    // 2. Dropping DpdkTcpConnect before completion aborts SYN_SENT and emits ConnectionReleased.
    let mut events = Vec::new();
    client_stack.drain_tcp_events(&mut events);
    let pending_fut = client_stack
        .connect_tcp(
            SocketAddrV4::new(Ipv4Addr::new(10, 42, 0, 99), 80),
            Some(41002),
        )
        .unwrap();
    drop(pending_fut);
    now_ns += 200_000;
    client_stack.poll_once(now_ns);
    assert!(client_stack.active_tcp_connections().is_empty());
    events.clear();
    client_stack.drain_tcp_events(&mut events);
    assert!(events.iter().any(|e| matches!(
        e,
        TcpPortEvent::ConnectionReleased {
            local_port: 41002,
            ..
        }
    )));

    // 3. shutdown_tcp wakes blocked listener accept and stream read/write with BrokenPipe.
    let listener = server_stack.listen_tcp(Some(8088)).unwrap();
    let mut c_fut = client_stack
        .connect_tcp(SocketAddrV4::new(ip_s, 8088), None)
        .unwrap();
    let (mut c_stream, mut s_stream, _) = handshake_pair(
        &net,
        &mut client_stack,
        &mut server_stack,
        &listener,
        &mut c_fut,
        &mut now_ns,
        (200_000, 40),
    );

    server_stack.shutdown_tcp();
    client_stack.shutdown_tcp();

    assert_eq!(
        poll_accept(&listener).unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    let mut scratch = Vec::new();
    assert_eq!(
        poll_stream_read(&mut c_stream, &mut scratch)
            .unwrap_err()
            .kind(),
        io::ErrorKind::BrokenPipe
    );
    assert_eq!(
        poll_stream_write(&mut s_stream, b"hello")
            .unwrap_err()
            .kind(),
        io::ErrorKind::BrokenPipe
    );
}

//= references/rfc/rfc6298.txt#section-5
//= type=test
//# (5.1) Every time a packet containing data is sent (including a
//#       retransmission), if the timer is not running, start it running
//#       so that it will expire after RTO seconds (for the current value
//#       of RTO).
//
//= references/rfc/rfc6298.txt#section-5
//= type=test
//# (5.6) Start the retransmission timer, such that it expires after RTO
//#       seconds (for the value of RTO after the doubling operation
//#       outlined in 5.5).
#[test]
fn tcp_rto_emits_only_one_smss_and_never_exceeds_mtu_on_retransmit() {
    let (net, mut client_stack, mut server_stack, _ip_c, ip_s) = build_pair(
        LinkProfile::default().with_latency_ns(100_000),
        |c| c.tcp.min_rto_ns = 50_000_000,
        |_| {},
    );
    let listener = server_stack.listen_tcp(Some(8090)).unwrap();
    let mut connect_fut = client_stack
        .connect_tcp(SocketAddrV4::new(ip_s, 8090), Some(43001))
        .unwrap();

    let mut now_ns = 0u64;
    let (mut c_stream, _s_stream, _) = handshake_pair(
        &net,
        &mut client_stack,
        &mut server_stack,
        &listener,
        &mut connect_fut,
        &mut now_ns,
        (200_000, 40),
    );

    // Sever link completely, write 10 MSS worth of data so 10 segments are in flight.
    net.set_profile(LinkProfile::default().with_loss_ppm(1_000_000));
    let data = vec![0x42u8; 10 * 1448];
    assert_eq!(
        poll_stream_write(&mut c_stream, &data).unwrap(),
        Some(data.len())
    );
    now_ns += 200_000;
    let initial = client_stack.poll_once(now_ns);
    assert!(initial.tx_frames >= 8);

    // Advance directly to RTO expiry (past TLP) and assert RFC 6298 §5.4 / RFC 6675 §5:
    // on RTO, cwnd resets to 1 SMSS so client transmits AT MOST 1 segment (NOT a 10-segment burst!).
    now_ns += 1_500_000_000;
    let rto_stats = client_stack.poll_once(now_ns);
    //= references/rfc/rfc5681.txt#section-3.1
    //= type=test
    //# Furthermore, upon a timeout (as specified in [RFC2988]) cwnd MUST be
    //# set to no more than the loss window, LW, which equals 1 full-sized
    //# segment (regardless of the value of IW).
    assert_eq!(
        rto_stats.tx_frames, 1,
        "RTO must emit strictly 1 SMSS segment, not burst all lost segments"
    );
}

#[test]
fn tcp_time_wait_restarts_2msl_on_fin_ignores_bare_ack_and_enforces_paws() {
    let (net, mut client_stack, mut server_stack, ip_c, ip_s) = build_pair(
        LinkProfile::default().with_latency_ns(100_000),
        |c| c.tcp.time_wait_ns = 10_000_000,
        |s| s.tcp.time_wait_ns = 10_000_000,
    );
    let mac_c = client_stack.device().mac_addr();
    let mac_s = server_stack.device().mac_addr();
    let listener = server_stack.listen_tcp(Some(8091)).unwrap();
    let mut connect_fut = client_stack
        .connect_tcp(SocketAddrV4::new(ip_s, 8091), Some(44001))
        .unwrap();
    let client_tuple = TcpTuple {
        local_port: 44001,
        remote: SocketAddrV4::new(ip_s, 8091),
    };

    let mut now_ns = 0u64;
    let (mut c_stream, mut s_stream, _) = handshake_pair(
        &net,
        &mut client_stack,
        &mut server_stack,
        &listener,
        &mut connect_fut,
        &mut now_ns,
        (200_000, 40),
    );

    // Close gracefully so client enters TIME_WAIT.
    assert!(poll_stream_shutdown(&mut c_stream).unwrap());
    assert!(poll_stream_shutdown(&mut s_stream).unwrap());
    for _ in 0..40 {
        now_ns += 200_000;
        step_pair(&net, &mut client_stack, &mut server_stack, now_ns);
        if client_stack.tcp_state(client_tuple) == Some(TcpState::TimeWait) {
            break;
        }
    }
    assert_eq!(
        client_stack.tcp_state(client_tuple),
        Some(TcpState::TimeWait)
    );

    let mut injector = net.attach_port(
        MacAddr::new([0x02, 0, 0, 0, 0, 77]),
        Arc::new(AtomicWaker::new()),
    );

    // 1. Bare empty ACK arriving in TIME_WAIT must NOT elicit an ACK reply (prevents ACK loops).
    let bare_ack = build_tcp_frame(
        Vec::new(),
        TcpFrameParams {
            dst_mac: mac_c,
            src_mac: mac_s,
            vlan_id: None,
            src_ip: ip_s,
            dst_ip: ip_c,
            src_port: 8091,
            dst_port: 44001,
            ip_id: 100,
            ecn: None,
            dont_fragment: true,
            seq: 1,
            ack: 1,
            flags: TCP_ACK,
            window: 65535,
            options: TcpOptions::default(),
            tso_segsz: 0,
        },
        &[],
        OffloadCaps::default(),
    );
    injector.tx_burst(&mut vec![bare_ack]);
    now_ns += 500_000;
    net.advance(now_ns);
    let ack_stats = client_stack.poll_once(now_ns);
    assert_eq!(
        ack_stats.tx_frames, 0,
        "bare ACK in TIME_WAIT must not reply"
    );

    // 2. Retransmitted FIN at +8 ms replies with ACK AND restarts the 10 ms 2MSL timer!
    now_ns += 7_500_000;
    let dup_fin = build_tcp_frame(
        Vec::new(),
        TcpFrameParams {
            dst_mac: mac_c,
            src_mac: mac_s,
            vlan_id: None,
            src_ip: ip_s,
            dst_ip: ip_c,
            src_port: 8091,
            dst_port: 44001,
            ip_id: 101,
            ecn: None,
            dont_fragment: true,
            seq: 1,
            ack: 1,
            flags: TCP_FIN | TCP_ACK,
            window: 65535,
            options: TcpOptions::default(),
            tso_segsz: 0,
        },
        &[],
        OffloadCaps::default(),
    );
    injector.tx_burst(&mut vec![dup_fin]);
    now_ns += 200_000;
    net.advance(now_ns);
    let fin_stats = client_stack.poll_once(now_ns);
    assert_eq!(fin_stats.tx_frames, 1);

    // At +4 ms after the retransmitted FIN (12 ms > original 10 ms 2MSL), MUST still be in TIME_WAIT!
    now_ns += 4_000_000;
    net.advance(now_ns);
    client_stack.poll_once(now_ns);
    assert_eq!(
        client_stack.tcp_state(client_tuple),
        Some(TcpState::TimeWait)
    );

    // 3. Stale-TSval SYN against TIME_WAIT on a listening port must NOT reincarnate (PAWS).
    let _c_listener = client_stack.listen_tcp(Some(44001)).unwrap();
    let stale_syn = build_tcp_frame(
        Vec::new(),
        TcpFrameParams {
            dst_mac: mac_c,
            src_mac: mac_s,
            vlan_id: None,
            src_ip: ip_s,
            dst_ip: ip_c,
            src_port: 8091,
            dst_port: 44001,
            ip_id: 102,
            ecn: None,
            dont_fragment: true,
            seq: 0x1000_0000,
            ack: 0,
            flags: TCP_SYN,
            window: 65535,
            options: TcpOptions {
                // Intentionally behind TS.Recent (wrapping u32::MAX - 5000 < ts_recent).
                timestamps: Some((u32::MAX - 5000, 0)),
                ..TcpOptions::default()
            },
            tso_segsz: 0,
        },
        &[],
        OffloadCaps::default(),
    );
    injector.tx_burst(&mut vec![stale_syn]);
    now_ns += 200_000;
    net.advance(now_ns);
    client_stack.poll_once(now_ns);
    assert_eq!(
        client_stack.tcp_state(client_tuple),
        Some(TcpState::TimeWait),
        "stale-TSval SYN must not bypass PAWS in TIME_WAIT"
    );

    // After full restarted 10 ms 2MSL elapses, TIME_WAIT expires cleanly.
    now_ns += 10_000_000;
    net.advance(now_ns);
    client_stack.poll_once(now_ns);
    assert_eq!(client_stack.tcp_state(client_tuple), None);
}

#[test]
fn tcp_simultaneous_open_establishes_and_transfers_data() {
    let (net, mut stack_a, mut stack_b, ip_a, ip_b) = build_pair(
        LinkProfile::default().with_latency_ns(200_000),
        |_| {},
        |_| {},
    );
    let mac_a = stack_a.device().mac_addr();
    let mac_b = stack_b.device().mac_addr();
    stack_a.insert_static_neighbor(ip_b, mac_b);
    stack_b.insert_static_neighbor(ip_a, mac_a);

    // Both endpoints actively connect to each other on the exact same 4-tuple simultaneously!
    let mut fut_a = stack_a
        .connect_tcp(SocketAddrV4::new(ip_b, 50002), Some(50001))
        .unwrap();
    let mut fut_b = stack_b
        .connect_tcp(SocketAddrV4::new(ip_a, 50001), Some(50002))
        .unwrap();

    let mut now_ns = 0u64;
    // Flush both SYNs into the network before either arrives (true simultaneous crossing).
    stack_a.poll_once(now_ns);
    stack_b.poll_once(now_ns);

    let mut stream_a = None;
    let mut stream_b = None;
    for _ in 0..40 {
        now_ns += 250_000;
        step_pair(&net, &mut stack_a, &mut stack_b, now_ns);
        if stream_a.is_none() {
            stream_a = poll_connect(&mut fut_a).unwrap();
        }
        if stream_b.is_none() {
            stream_b = poll_connect(&mut fut_b).unwrap();
        }
        if stream_a.is_some() && stream_b.is_some() {
            break;
        }
    }
    let mut stream_a = stream_a.expect("peer A established via simultaneous open");
    let mut stream_b = stream_b.expect("peer B established via simultaneous open");

    assert_eq!(
        poll_stream_write(&mut stream_a, b"ping-sim-open").unwrap(),
        Some(13)
    );
    assert_eq!(
        poll_stream_write(&mut stream_b, b"pong-sim-open").unwrap(),
        Some(13)
    );
    let mut rx_a = Vec::new();
    let mut rx_b = Vec::new();
    for _ in 0..30 {
        now_ns += 250_000;
        step_pair(&net, &mut stack_a, &mut stack_b, now_ns);
        let _ = poll_stream_read(&mut stream_a, &mut rx_a).unwrap();
        let _ = poll_stream_read(&mut stream_b, &mut rx_b).unwrap();
        if rx_a.len() == 13 && rx_b.len() == 13 {
            break;
        }
    }
    assert_eq!(rx_b, b"ping-sim-open");
    assert_eq!(rx_a, b"pong-sim-open");
}

#[test]
fn tcp_pluggable_cc_factory_invokes_custom_controller() {
    struct CountingCc {
        inner: Cubic,
        acks: Arc<AtomicUsize>,
    }

    impl CongestionControl for CountingCc {
        fn cwnd(&self) -> u32 {
            self.inner.cwnd()
        }
        fn ssthresh(&self) -> u32 {
            self.inner.ssthresh()
        }
        fn on_ack(&mut self, acked_bytes: u32, rtt_ns: Option<u64>, now_ns: u64) {
            self.acks.fetch_add(1, Ordering::Relaxed);
            self.inner.on_ack(acked_bytes, rtt_ns, now_ns);
        }
        fn on_congestion_event(&mut self, now_ns: u64) {
            self.inner.on_congestion_event(now_ns);
        }
        fn on_rto(&mut self, now_ns: u64) {
            self.inner.on_rto(now_ns);
        }
        fn on_spurious_retransmit(&mut self) {
            self.inner.on_spurious_retransmit();
        }
        fn on_mss_change(&mut self, new_mss: u32) {
            self.inner.on_mss_change(new_mss);
        }
    }

    let created = Arc::new(AtomicUsize::new(0));
    let acks = Arc::new(AtomicUsize::new(0));
    let created_bg = Arc::clone(&created);
    let acks_bg = Arc::clone(&acks);

    let (net, mut client_stack, mut server_stack, _ip_c, ip_s) = build_pair(
        LinkProfile::default().with_latency_ns(100_000),
        |c| {
            c.tcp = c
                .tcp
                .clone()
                .with_cc_factory(Arc::new(move |mss, max_cwnd| {
                    created_bg.fetch_add(1, Ordering::Relaxed);
                    Box::new(CountingCc {
                        inner: Cubic::new(mss, max_cwnd),
                        acks: Arc::clone(&acks_bg),
                    })
                }));
        },
        |_| {},
    );
    let listener = server_stack.listen_tcp(Some(8095)).unwrap();
    let mut connect_fut = client_stack
        .connect_tcp(SocketAddrV4::new(ip_s, 8095), None)
        .unwrap();
    assert_eq!(created.load(Ordering::Relaxed), 1);

    let mut now_ns = 0u64;
    let (mut c_stream, mut s_stream, _) = handshake_pair(
        &net,
        &mut client_stack,
        &mut server_stack,
        &listener,
        &mut connect_fut,
        &mut now_ns,
        (200_000, 40),
    );

    let payload = vec![0x33u8; 8192];
    assert_eq!(
        poll_stream_write(&mut c_stream, &payload).unwrap(),
        Some(8192)
    );
    let mut got = Vec::new();
    for _ in 0..40 {
        now_ns += 200_000;
        step_pair(&net, &mut client_stack, &mut server_stack, now_ns);
        let _ = poll_stream_read(&mut s_stream, &mut got).unwrap();
        if got.len() == payload.len() {
            break;
        }
    }
    assert_eq!(got, payload);
    assert!(acks.load(Ordering::Relaxed) >= 1);
}

#[test]
fn tcp_isolated_port_requires_static_neighbor_for_connect() {
    struct NoArpDev {
        mac: MacAddr,
    }

    impl PacketDevice for NoArpDev {
        fn mac_addr(&self) -> MacAddr {
            self.mac
        }
        fn mtu(&self) -> u16 {
            1500
        }
        fn offloads(&self) -> OffloadCaps {
            OffloadCaps::default()
        }
        fn receives_arp(&self) -> bool {
            false
        }
        fn rx_burst(&mut self, _out: &mut Vec<RxPacket>, _max: usize) -> usize {
            0
        }
        fn tx_burst(&mut self, pkts: &mut Vec<TxPacket>) -> usize {
            let n = pkts.len();
            pkts.clear();
            n
        }
    }

    let ip_local = Ipv4Addr::new(10, 99, 0, 1);
    let ip_peer = Ipv4Addr::new(10, 99, 0, 2);
    let mut stack = NetStack::new(
        NoArpDev {
            mac: MacAddr::new([0x02, 0, 0, 0, 0, 9]),
        },
        NetConfig::new(ip_local, 24, ip_local),
    )
    .unwrap();

    let err = stack
        .connect_tcp(SocketAddrV4::new(ip_peer, 443), None)
        .unwrap_err();
    assert!(matches!(
        err,
        AioductDpdkNetError::NeighborUnreachable { next_hop } if next_hop == ip_peer
    ));

    stack.insert_static_neighbor(ip_peer, MacAddr::new([0x02, 0, 0, 0, 0, 8]));
    let _conn = stack
        .connect_tcp(SocketAddrV4::new(ip_peer, 443), None)
        .unwrap();
}

#[test]
fn tcp_standalone_fin_accepted_at_zero_receive_window() {
    let (net, mut client_stack, mut server_stack, _ip_c, ip_s) = build_pair(
        LinkProfile::default().with_latency_ns(100_000),
        |_| {},
        |c| {
            c.tcp.rx_buffer_bytes = 4096;
            c.tcp.delayed_ack_ns = 0;
        },
    );
    let listener = server_stack.listen_tcp(Some(8096)).unwrap();
    let mut connect_fut = client_stack
        .connect_tcp(SocketAddrV4::new(ip_s, 8096), None)
        .unwrap();
    let mut now_ns = 0u64;
    let (mut c_stream, mut s_stream, client_peer) = handshake_pair(
        &net,
        &mut client_stack,
        &mut server_stack,
        &listener,
        &mut connect_fut,
        &mut now_ns,
        (200_000, 40),
    );
    let server_tuple = TcpTuple {
        local_port: 8096,
        remote: client_peer,
    };

    // Fill the server's entire 4096-byte RX ring so server advertises RCV.WND == 0.
    let payload = vec![0x5Au8; 4096];
    assert_eq!(
        poll_stream_write(&mut c_stream, &payload).unwrap(),
        Some(4096)
    );
    for _ in 0..30 {
        now_ns += 200_000;
        step_pair(&net, &mut client_stack, &mut server_stack, now_ns);
    }

    // Close client write half while server RX buffer is still completely full (`RCV.WND == 0`).
    assert!(poll_stream_shutdown(&mut c_stream).unwrap());
    for _ in 0..40 {
        now_ns += 500_000;
        step_pair(&net, &mut client_stack, &mut server_stack, now_ns);
    }

    // Drain server RX buffer and confirm all 4096 bytes + clean EOF arrive.
    let mut got = Vec::new();
    let mut saw_eof = false;
    for _ in 0..60 {
        now_ns += 1_000_000;
        step_pair(&net, &mut client_stack, &mut server_stack, now_ns);
        if let Some(0) = poll_stream_read(&mut s_stream, &mut got).unwrap() {
            saw_eof = true;
            break;
        }
    }
    assert_eq!(got, payload);
    assert!(
        saw_eof,
        "server must receive EOF cleanly after zero-window FIN"
    );
    assert_eq!(
        server_stack.tcp_state(server_tuple),
        Some(TcpState::CloseWait)
    );
}

#[test]
fn tcp_retransmitted_syn_in_syn_received_reemits_syn_ack() {
    let (net, mut client_stack, mut server_stack, ip_c, ip_s) = build_pair(
        LinkProfile::default().with_latency_ns(100_000),
        |c| {
            c.static_neighbors.push((
                Ipv4Addr::new(10, 42, 0, 2),
                MacAddr::new([0x02, 0, 0, 0, 0, 2]),
            ));
            c.tcp.min_rto_ns = 100_000_000;
        },
        |c| {
            c.static_neighbors.push((
                Ipv4Addr::new(10, 42, 0, 1),
                MacAddr::new([0x02, 0, 0, 0, 0, 1]),
            ));
            // Suppress server SYN-ACK RTO so only client SYN retransmission drives recovery.
            c.tcp.min_rto_ns = 10_000_000_000;
        },
    );
    let listener = server_stack.listen_tcp(Some(8097)).unwrap();
    let mut connect_fut = client_stack
        .connect_tcp(SocketAddrV4::new(ip_s, 8097), None)
        .unwrap();

    // Deliver client SYN to server, then drop the server's first SYN-ACK before client reads it.
    let mut now_ns = 1_000_000u64;
    client_stack.poll_once(now_ns);
    now_ns += 500_000;
    net.advance(now_ns);
    server_stack.poll_once(now_ns);
    let server_tuple = TcpTuple {
        local_port: 8097,
        remote: SocketAddrV4::new(ip_c, client_stack.active_tcp_connections()[0].local_port),
    };
    assert_eq!(
        server_stack.tcp_state(server_tuple),
        Some(TcpState::SynReceived)
    );

    now_ns += 500_000;
    net.advance(now_ns);
    let mut dropped = Vec::new();
    let dropped_count = client_stack.device_mut().rx_burst(&mut dropped, 16);
    assert!(dropped_count >= 1, "server should have emitted SYN|ACK");
    client_stack.poll_once(now_ns);
    assert!(poll_connect(&mut connect_fut).unwrap().is_none());

    // Advance past client SYN RTO (~1s); server SYN-ACK RTO is 10s away, so the retransmitted
    // pure SYN arriving in SynReceived must elicit a fresh SYN|ACK and complete the handshake.
    let mut connected = None;
    for _ in 0..25 {
        now_ns += 100_000_000;
        step_pair(&net, &mut client_stack, &mut server_stack, now_ns);
        if connected.is_none() {
            connected = poll_connect(&mut connect_fut).unwrap();
        }
        if connected.is_some() && poll_accept(&listener).unwrap().is_some() {
            break;
        }
    }
    assert!(
        connected.is_some(),
        "retransmitted pure SYN in SynReceived must elicit SYN|ACK and complete handshake"
    );
}

#[test]
fn tcp_ooo_never_shrinks_advertised_window_right_edge() {
    let (net, mut client_stack, mut server_stack, _ip_c, ip_s) = build_pair(
        LinkProfile::default()
            .with_latency_ns(500_000)
            .with_reorder_ppm(350_000),
        |c| {
            c.tcp.tx_buffer_bytes = 256 * 1024;
        },
        |c| {
            // Small RX ring where OOO segments would shrink RCV.WND to zero if double-subtracted.
            c.tcp.rx_buffer_bytes = 8192;
            c.tcp.max_ooo_bytes = 8192;
            c.tcp.delayed_ack_ns = 0;
        },
    );
    let listener = server_stack.listen_tcp(Some(8098)).unwrap();
    let mut connect_fut = client_stack
        .connect_tcp(SocketAddrV4::new(ip_s, 8098), None)
        .unwrap();
    let mut now_ns = 0u64;
    let (mut c_stream, mut s_stream, _) = handshake_pair(
        &net,
        &mut client_stack,
        &mut server_stack,
        &listener,
        &mut connect_fut,
        &mut now_ns,
        (1_000_000, 120),
    );

    let payload: Vec<u8> = (0..65_536u32)
        .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
        .collect();
    let mut sent = 0usize;
    let mut got = Vec::with_capacity(payload.len());
    for _ in 0..4000 {
        if sent < payload.len()
            && let Some(n) = poll_stream_write(&mut c_stream, &payload[sent..]).unwrap()
        {
            sent += n;
        }
        now_ns += 500_000;
        step_pair(&net, &mut client_stack, &mut server_stack, now_ns);
        let _ = poll_stream_read(&mut s_stream, &mut got).unwrap();
        if got.len() == payload.len() {
            break;
        }
    }
    assert_eq!(got, payload);
}

#[test]
fn tcp_rx_batch_flushes_staged_data_before_completing_parked_fin() {
    // Exercise the exact race where an empty out-of-order FIN parks `pending_fin_seq` while
    // `reass` remains empty, and the missing in-order data segment then arrives in `Established`.
    // A custom `Wake` callback reads the stream immediately when `rx_waker` fires inside
    // `poll_once` (before `finish_rx_batch` runs) so any premature `mark_rx_eof()` before
    // flushing staged data immediately fails with `Some(0)` EOF.
    struct ReadOnWake {
        stream: Mutex<DpdkTcpStream>,
        first_read: Mutex<Option<(Option<usize>, Vec<u8>)>>,
    }

    impl Wake for ReadOnWake {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            let mut slot = self.first_read.lock();
            if slot.is_some() {
                return;
            }
            let mut stream = self.stream.lock();
            let mut buf = Vec::new();
            let res = poll_stream_read(&mut stream, &mut buf).unwrap();
            *slot = Some((res, buf));
        }
    }

    let (net, mut client_stack, mut server_stack, ip_c, ip_s) = build_pair(
        LinkProfile::default(),
        |_| {},
        |c| {
            // Ensure RX batching (`delayed_ack_ns > 0`) is enabled.
            c.tcp.delayed_ack_ns = 40_000_000;
        },
    );
    let listener = server_stack.listen_tcp(Some(8101)).unwrap();
    let mut connect_fut = client_stack
        .connect_tcp(SocketAddrV4::new(ip_s, 8101), Some(41001))
        .unwrap();
    let mut now_ns = 0u64;
    let (mut c_stream, s_stream, _) = handshake_pair(
        &net,
        &mut client_stack,
        &mut server_stack,
        &listener,
        &mut connect_fut,
        &mut now_ns,
        (1_000_000, 120),
    );

    // Send a short payload so the client emits one in-order data segment.
    let payload = b"final-payload-before-parked-fin-must-not-be-lost".to_vec();
    let written = poll_stream_write(&mut c_stream, &payload).unwrap().unwrap();
    assert_eq!(written, payload.len());
    now_ns += 1_000_000;
    client_stack.poll_once(now_ns);
    net.advance(now_ns);

    // Intercept the data frame from server's RX queue and forge an empty out-of-order FIN
    // immediately at `seq + payload.len()`, delivering the empty FIN BEFORE the data frame.
    let mut intercepted = Vec::new();
    let got_frames = server_stack.device_mut().rx_burst(&mut intercepted, 16);
    assert_eq!(got_frames, 1);
    let data_frame = intercepted.remove(0);

    let eth = EtherFrame::parse(&data_frame.data).unwrap();
    let ip = Ipv4Packet::parse(eth.payload, data_frame.meta).unwrap();
    assert_eq!(ip.proto, IP_PROTO_TCP);
    let tcp = TcpSegment::parse(ip.src, ip.dst, ip.payload, data_frame.meta).unwrap();
    assert_eq!(tcp.payload, payload.as_slice());

    let ooo_fin_frame = build_tcp_frame(
        Vec::new(),
        TcpFrameParams {
            dst_mac: eth.dst_mac,
            src_mac: eth.src_mac,
            vlan_id: eth.vlan_id,
            src_ip: ip_c,
            dst_ip: ip_s,
            src_port: tcp.src_port,
            dst_port: tcp.dst_port,
            ip_id: 9999,
            ecn: None,
            dont_fragment: true,
            seq: tcp.seq.wrapping_add(payload.len() as u32),
            ack: tcp.ack,
            flags: TCP_ACK | TCP_FIN,
            window: tcp.window,
            options: tcp.options,
            tso_segsz: 0,
        },
        &[],
        OffloadCaps::default(),
    );

    // Register `ReadOnWake` as `s_stream`'s `rx_waker` before processing the burst.
    let reader = Arc::new(ReadOnWake {
        stream: Mutex::new(s_stream),
        first_read: Mutex::new(None),
    });
    {
        let waker = Waker::from(Arc::clone(&reader));
        let mut cx = Context::from_waker(&waker);
        let mut tmp = [0u8; 64];
        let mut rbuf = ReadBuf::new(&mut tmp);
        let mut stream = reader.stream.lock();
        assert!(matches!(
            Pin::new(&mut *stream).poll_read(&mut cx, rbuf.unfilled()),
            Poll::Pending
        ));
    }

    // Feed OOO empty FIN first, then the missing in-order data frame through the virtual wire
    // into a single `server_stack.poll_once()` RX burst.
    let mut injected = vec![
        ooo_fin_frame,
        TxPacket {
            data: data_frame.data,
            meta: TxFrameMeta::default(),
        },
    ];
    assert_eq!(client_stack.device_mut().tx_burst(&mut injected), 2);
    now_ns += 1_000_000;
    net.advance(now_ns);
    server_stack.poll_once(now_ns);

    let (wake_n, wake_bytes) = reader
        .first_read
        .lock()
        .take()
        .expect("rx_waker must fire during poll_once");
    assert_eq!(
        wake_n,
        Some(payload.len()),
        "reader woke with premature EOF or missing staged bytes"
    );
    assert_eq!(wake_bytes, payload);

    let mut trailing = Vec::new();
    let mut stream = reader.stream.lock();
    assert_eq!(
        poll_stream_read(&mut stream, &mut trailing).unwrap(),
        Some(0),
        "EOF must arrive immediately after final payload"
    );
}

#[test]
fn tcp_rejected_passive_syn_preserves_other_conn_flushed_ack() {
    // Establish Conn A, exhaust its initial 16-segment quick-ACK budget so subsequent in-order
    // segments remain staged in `RxBatchStage` (coalesced up to 32 segments), then deliver 2
    // staged segments for Conn A followed by a passive SYN for Conn B in the SAME RX burst where
    // `on_tcp_event` rejects Conn B's `ConnectionBound`. Conn A's cumulative ACK flushed by
    // `finish_rx_batch` MUST still be transmitted and NOT truncated with Conn B's SYN-ACK.
    let (net, mut client_stack, mut server_stack, _ip_c, ip_s) = build_pair(
        LinkProfile::default(),
        |_| {},
        |c| {
            c.tcp.delayed_ack_ns = 40_000_000;
        },
    );
    let listener_a = server_stack.listen_tcp(Some(8102)).unwrap();
    let _listener_b = server_stack.listen_tcp(Some(8103)).unwrap();
    let mut connect_a = client_stack
        .connect_tcp(SocketAddrV4::new(ip_s, 8102), Some(41002))
        .unwrap();
    let mut now_ns = 0u64;
    let (mut c_a, mut s_a, _) = handshake_pair(
        &net,
        &mut client_stack,
        &mut server_stack,
        &listener_a,
        &mut connect_a,
        &mut now_ns,
        (1_000_000, 120),
    );

    // Exhaust Conn A's initial 16-segment quick-ACK budget so steady-state 32-segment staging
    // is active.
    let warmup = vec![0x33u8; 20 * 1448];
    let mut sent = 0usize;
    let mut drained = Vec::new();
    for _ in 0..80 {
        if sent < warmup.len()
            && let Some(n) = poll_stream_write(&mut c_a, &warmup[sent..]).unwrap()
        {
            sent += n;
        }
        now_ns += 1_000_000;
        step_pair(&net, &mut client_stack, &mut server_stack, now_ns);
        while let Some(n) = poll_stream_read(&mut s_a, &mut drained).unwrap() {
            if n == 0 {
                break;
            }
        }
        if drained.len() == warmup.len() {
            break;
        }
    }
    assert_eq!(drained.len(), warmup.len());
    // Flush any remaining client ACKs so the wire is quiet before the burst.
    for _ in 0..5 {
        now_ns += 50_000_000;
        step_pair(&net, &mut client_stack, &mut server_stack, now_ns);
    }

    // Emit 2 full-sized segments on Conn A FIRST so they precede Conn B's passive SYN in the
    // exact same `server_stack` RX burst (`connect_tcp` enqueues its SYN immediately into
    // `client_stack.tx_queue`, whereas `poll_stream_write` flushes on `client_stack.poll_once`).
    let data = vec![0x42u8; 2920];
    let n = poll_stream_write(&mut c_a, &data).unwrap().unwrap();
    assert_eq!(n, data.len());
    now_ns += 1_000_000;
    client_stack.poll_once(now_ns);
    let _connect_b = client_stack
        .connect_tcp(SocketAddrV4::new(ip_s, 8103), Some(41003))
        .unwrap();
    client_stack.poll_once(now_ns);
    net.advance(now_ns);

    // Verify wire ordering: Conn A's data segments MUST arrive before Conn B's SYN in the
    // server's RX queue, then re-inject them unchanged so `server_stack` processes them together
    // in one burst.
    let mut queued_for_server = Vec::new();
    let got = server_stack
        .device_mut()
        .rx_burst(&mut queued_for_server, 16);
    assert!(
        got >= 3,
        "expected >=2 Conn A data segments plus Conn B SYN, got {got}"
    );
    let dst_ports: Vec<u16> = queued_for_server
        .iter()
        .map(|pkt| {
            let eth = EtherFrame::parse(&pkt.data).unwrap();
            let ip = Ipv4Packet::parse(eth.payload, pkt.meta).unwrap();
            TcpSegment::parse(ip.src, ip.dst, ip.payload, pkt.meta)
                .unwrap()
                .dst_port
        })
        .collect();
    assert_eq!(
        dst_ports.first(),
        Some(&8102),
        "Conn A data must precede Conn B SYN in server RX burst: {dst_ports:?}"
    );
    assert_eq!(
        dst_ports.last(),
        Some(&8103),
        "Conn B SYN must trail Conn A data in server RX burst: {dst_ports:?}"
    );
    let mut reinject: Vec<TxPacket> = queued_for_server
        .into_iter()
        .map(|pkt| TxPacket {
            data: pkt.data,
            meta: TxFrameMeta::default(),
        })
        .collect();
    let reinject_len = reinject.len();
    assert_eq!(
        client_stack.device_mut().tx_burst(&mut reinject),
        reinject_len
    );
    now_ns += 1_000_000;
    net.advance(now_ns);

    // Server processes the burst with an event hook rejecting Conn B (`local_port == 8103`).
    let mut rejected_b = false;
    server_stack.poll_once_with_tcp_event_hook(now_ns, |ev| {
        if matches!(
            ev,
            TcpPortEvent::ConnectionBound {
                local_port: 8103,
                ..
            }
        ) {
            rejected_b = true;
            false
        } else {
            true
        }
    });
    assert!(rejected_b, "Conn B passive SYN should have been rejected");
    net.advance(now_ns);

    // Inspect every TCP frame emitted by server: Conn A MUST have received its ACK, and Conn B
    // MUST have received zero SYN|ACK.
    let mut server_tx = Vec::new();
    let _ = client_stack.device_mut().rx_burst(&mut server_tx, 32);
    let mut saw_ack_for_a = false;
    let mut saw_syn_ack_for_b = false;
    for pkt in &server_tx {
        let eth = EtherFrame::parse(&pkt.data).unwrap();
        let ip = Ipv4Packet::parse(eth.payload, pkt.meta).unwrap();
        if ip.proto != IP_PROTO_TCP {
            continue;
        }
        let seg = TcpSegment::parse(ip.src, ip.dst, ip.payload, pkt.meta).unwrap();
        if seg.src_port == 8102 && (seg.flags & TCP_ACK) != 0 {
            saw_ack_for_a = true;
        }
        if seg.src_port == 8103 && (seg.flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK) {
            saw_syn_ack_for_b = true;
        }
    }
    assert!(
        saw_ack_for_a,
        "Conn A's flushed cumulative ACK was truncated by Conn B's rejected SYN"
    );
    assert!(!saw_syn_ack_for_b, "rejected Conn B must emit zero SYN|ACK");
}

//= references/rfc/rfc9293.txt#section-3.8.6.2.2
//= type=test
//# A TCP implementation MUST include a SWS avoidance algorithm in the
//# receiver (MUST-39).
#[test]
fn tcp_gated_window_update_avoids_storm_and_reopens_zero_window() {
    // Verify that reading small chunks from a mostly-empty 256 KiB RX ring does NOT trigger
    // unsolicited pure-ACK window updates, while draining a full/zero-window ring still triggers
    // an immediate window-update ACK (RFC 9293 §3.8.6.2.2).
    let (net, mut client_stack, mut server_stack, _ip_c, ip_s) = build_pair(
        LinkProfile::default(),
        |c| {
            c.tcp.tx_buffer_bytes = 256 * 1024;
        },
        |c| {
            c.tcp.rx_buffer_bytes = 256 * 1024;
        },
    );
    let listener = server_stack.listen_tcp(Some(8104)).unwrap();
    let mut connect_fut = client_stack
        .connect_tcp(SocketAddrV4::new(ip_s, 8104), Some(41004))
        .unwrap();
    let mut now_ns = 0u64;
    let (mut c_stream, mut s_stream, _) = handshake_pair(
        &net,
        &mut client_stack,
        &mut server_stack,
        &listener,
        &mut connect_fut,
        &mut now_ns,
        (1_000_000, 120),
    );

    // Send 8 KiB on a 256 KiB ring (>96% open): draining 8 KiB must NOT emit a pure window update.
    let small = vec![0x11u8; 8 * 1024];
    assert_eq!(
        poll_stream_write(&mut c_stream, &small).unwrap(),
        Some(small.len())
    );
    for _ in 0..8 {
        now_ns += 1_000_000;
        step_pair(&net, &mut client_stack, &mut server_stack, now_ns);
    }
    let mut tmp = Vec::new();
    while let Some(n) = poll_stream_read(&mut s_stream, &mut tmp).unwrap() {
        if n == 0 {
            break;
        }
    }
    assert_eq!(tmp.len(), small.len());

    now_ns += 1_000_000;
    server_stack.poll_once(now_ns);
    net.advance(now_ns);
    let mut spurious = Vec::new();
    let _ = client_stack.device_mut().rx_burst(&mut spurious, 16);
    let pure_acks = spurious
        .iter()
        .filter(|pkt| {
            let eth = EtherFrame::parse(&pkt.data).unwrap();
            let ip = Ipv4Packet::parse(eth.payload, pkt.meta).unwrap();
            ip.proto == IP_PROTO_TCP
                && TcpSegment::parse(ip.src, ip.dst, ip.payload, pkt.meta)
                    .unwrap()
                    .payload
                    .is_empty()
        })
        .count();
    assert_eq!(
        pure_acks, 0,
        "draining 8 KiB from a 256 KiB open RX ring should not emit unsolicited window-update ACKs"
    );

    // Now fill the entire 256 KiB RX ring until RCV.WND == 0, then drain it and confirm a
    // window-update ACK is emitted immediately without waiting for Persist!
    let big = vec![0x22u8; 300 * 1024];
    let mut sent = 0usize;
    for _ in 0..300 {
        if sent < big.len()
            && let Some(n) = poll_stream_write(&mut c_stream, &big[sent..]).unwrap()
        {
            sent += n;
        }
        now_ns += 1_000_000;
        step_pair(&net, &mut client_stack, &mut server_stack, now_ns);
    }
    let mut drained = Vec::with_capacity(big.len());
    while let Some(n) = poll_stream_read(&mut s_stream, &mut drained).unwrap() {
        if n == 0 {
            break;
        }
    }
    assert!(
        drained.len() >= 256 * 1024,
        "expected full 256 KiB ring before zero-window reopen, got {}",
        drained.len()
    );
    // Single server tick (1 ms, far shorter than 1s Persist timer) MUST emit the window update.
    now_ns += 1_000_000;
    server_stack.poll_once(now_ns);
    net.advance(now_ns);
    let mut updates = Vec::new();
    let got_update = client_stack.device_mut().rx_burst(&mut updates, 16);
    assert!(
        got_update >= 1,
        "reopening a full/zero RX window must immediately emit a window-update ACK"
    );
}

#[test]
fn tcp_rtx_byte_ring_wraps_and_retransmits_exact_slices() {
    let mut rtx = RetransmitQueue::new(SeqNum(1000), 200_000_000);
    let mut next_byte = 0u32;
    let mut now_ns = 1_000_000u64;

    // Use a non-power-of-two MSS stride (1448 B) across 30 cycles (~130 KiB > 64 KiB initial
    // ByteRing backing) so wraparound splits individual `copy_payload` reads across `s1` and `s2`.
    const MSS: usize = 1448;
    const CHUNK_LEN: usize = MSS * 3;
    const ACK_STEP: u32 = (MSS * 2) as u32;
    let mut carry_tail = Vec::<u8>::new();

    for round in 0..30u32 {
        let mut chunk = vec![0u8; CHUNK_LEN];
        for b in &mut chunk {
            *b = (next_byte.wrapping_mul(37) ^ (round * 13)) as u8;
            next_byte = next_byte.wrapping_add(1);
        }
        let seg_start = rtx.snd_nxt;
        rtx.record_data_sent(&chunk, MSS, RecordFin::No, now_ns);

        // Verify exact slice retrieval for every sub-segment AND a wider multi-MSS span from
        // `snd_una` that straddles the internal ring wrap boundary (`offset < s1.len() < offset+len`).
        for sub in 0..3usize {
            let seq = seg_start.wrapping_add((sub * MSS) as u32);
            let mut copied = Vec::new();
            rtx.copy_payload(seq, MSS as u32, &mut copied);
            assert_eq!(copied.as_slice(), &chunk[sub * MSS..(sub + 1) * MSS]);
        }
        let mut expected_window = Vec::with_capacity(carry_tail.len() + chunk.len());
        expected_window.extend_from_slice(&carry_tail);
        expected_window.extend_from_slice(&chunk);
        let mut full_copied = Vec::new();
        rtx.copy_payload(rtx.snd_una, expected_window.len() as u32, &mut full_copied);
        assert_eq!(full_copied, expected_window);

        // ACK the first 2*MSS of the new chunk (plus any prior carry), leaving 1*MSS unacked.
        now_ns += 1_000_000;
        let _ = rtx.on_ack(AckInput {
            ack: seg_start.wrapping_add(ACK_STEP),
            sack_blocks: &[],
            ts_rtt_ns: None,
            now_ns,
            is_pure_dupack: false,
        });
        carry_tail.clear();
        carry_tail.extend_from_slice(&chunk[MSS * 2..]);
    }

    // Drain remaining unacked tail and ensure payload stays byte-exact until full ACK.
    let rem_seq = rtx.snd_una;
    let rem_len = rem_seq.distance_to(rtx.snd_nxt);
    assert_eq!(rem_len as usize, MSS);
    let mut tail = Vec::new();
    rtx.copy_payload(rem_seq, rem_len, &mut tail);
    assert_eq!(tail, carry_tail);
    now_ns += 1_000_000;
    let _ = rtx.on_ack(AckInput {
        ack: rtx.snd_nxt,
        sack_blocks: &[],
        ts_rtt_ns: None,
        now_ns,
        is_pure_dupack: false,
    });
    assert!(!rtx.has_unacked());
}

fn transfer_bytes(
    net: &SimNetwork,
    stacks: (
        &mut NetStack<SimPacketDevice>,
        &mut NetStack<SimPacketDevice>,
    ),
    streams: (&mut DpdkTcpStream, &mut DpdkTcpStream),
    payload: &[u8],
    now_ns: &mut u64,
    (step_ns, max_ticks): (u64, usize),
) -> Vec<u8> {
    let (client_stack, server_stack) = stacks;
    let (c_stream, s_stream) = streams;
    let mut sent = 0usize;
    let mut got = Vec::with_capacity(payload.len());
    for _ in 0..max_ticks {
        if sent < payload.len()
            && let Some(n) = poll_stream_write(c_stream, &payload[sent..]).unwrap()
        {
            sent += n;
        }
        *now_ns += step_ns;
        step_pair(net, client_stack, server_stack, *now_ns);
        let _ = poll_stream_read(s_stream, &mut got).unwrap();
        if got.len() == payload.len() {
            break;
        }
    }
    got
}

#[test]
fn tcp_ecn_rfc3168_negotiates_marks_ect0_and_echoes_ce() {
    let (net, mut client_stack, mut server_stack, ip_c, ip_s) = build_pair(
        LinkProfile::default()
            .with_latency_ns(500_000)
            .with_bandwidth_bps(50_000_000)
            .with_ecn_mark_threshold_bytes(4 * 1024),
        |c| {
            c.tcp.ecn_mode = EcnMode::Rfc3168;
            c.tcp.delayed_ack_ns = 5_000_000;
        },
        |c| {
            c.tcp.ecn_mode = EcnMode::Rfc3168;
            c.tcp.delayed_ack_ns = 5_000_000;
        },
    );
    let listener = server_stack.listen_tcp(Some(8101)).unwrap();
    let mut connect_fut = client_stack
        .connect_tcp(SocketAddrV4::new(ip_s, 8101), None)
        .unwrap();
    let mut now_ns = 0u64;
    let (mut c_stream, mut s_stream, _) = handshake_pair(
        &net,
        &mut client_stack,
        &mut server_stack,
        &listener,
        &mut connect_fut,
        &mut now_ns,
        (500_000, 120),
    );
    let c_tuple = TcpTuple {
        local_port: c_stream.local_addr().port(),
        remote: SocketAddrV4::new(ip_s, 8101),
    };
    let s_tuple = TcpTuple {
        local_port: 8101,
        remote: SocketAddrV4::new(ip_c, c_stream.local_addr().port()),
    };
    assert_eq!(client_stack.tcp_ecn_enabled(c_tuple), Some(true));
    assert_eq!(server_stack.tcp_ecn_enabled(s_tuple), Some(true));

    let payload: Vec<u8> = (0..64 * 1024u32)
        .map(|i| (i.wrapping_mul(17) & 0xff) as u8)
        .collect();
    let got = transfer_bytes(
        &net,
        (&mut client_stack, &mut server_stack),
        (&mut c_stream, &mut s_stream),
        &payload,
        &mut now_ns,
        (250_000, 2000),
    );
    assert_eq!(got, payload);
    //= references/rfc/rfc3168.txt#section-6.1.2
    //= type=test
    //# When only one ECT codepoint is needed by a sender for all packets sent on a TCP connection,
    //# ECT(0) SHOULD be used.
    assert!(
        net.stats().ecn_ce_marks > 0,
        "ECN-negotiated data segments must carry ECT(0) and receive CE marks at bottleneck"
    );
}

#[test]
fn tcp_ecn_falls_back_cleanly_with_non_ecn_peer() {
    let (net, mut client_stack, mut server_stack, ip_c, ip_s) = build_pair(
        LinkProfile::default()
            .with_latency_ns(500_000)
            .with_bandwidth_bps(50_000_000)
            .with_ecn_mark_threshold_bytes(1),
        |c| {
            c.tcp.ecn_mode = EcnMode::Rfc3168;
        },
        |c| {
            c.tcp.ecn_mode = EcnMode::Disabled;
        },
    );
    let listener = server_stack.listen_tcp(Some(8102)).unwrap();
    let mut connect_fut = client_stack
        .connect_tcp(SocketAddrV4::new(ip_s, 8102), None)
        .unwrap();
    let mut now_ns = 0u64;
    let (mut c_stream, mut s_stream, _) = handshake_pair(
        &net,
        &mut client_stack,
        &mut server_stack,
        &listener,
        &mut connect_fut,
        &mut now_ns,
        (500_000, 120),
    );
    let c_tuple = TcpTuple {
        local_port: c_stream.local_addr().port(),
        remote: SocketAddrV4::new(ip_s, 8102),
    };
    let s_tuple = TcpTuple {
        local_port: 8102,
        remote: SocketAddrV4::new(ip_c, c_stream.local_addr().port()),
    };
    assert_eq!(client_stack.tcp_ecn_enabled(c_tuple), Some(false));
    assert_eq!(server_stack.tcp_ecn_enabled(s_tuple), Some(false));

    let payload = vec![0x5cu8; 16 * 1024];
    let got = transfer_bytes(
        &net,
        (&mut client_stack, &mut server_stack),
        (&mut c_stream, &mut s_stream),
        &payload,
        &mut now_ns,
        (250_000, 1000),
    );
    assert_eq!(got, payload);
    assert_eq!(
        net.stats().ecn_ce_marks,
        0,
        "non-ECN fallback must never emit ECT codepoints on the wire"
    );
}

#[test]
fn tcp_ecn_disables_on_faulty_syn_ack_reflecting_ece_and_cwr() {
    // RFC 3168 §6.1.1.2: a faulty peer echoing BOTH ECE and CWR on SYN-ACK must NOT enable ECN.
    let net = SimNetwork::new(LinkProfile::default());
    let mac_client = MacAddr::new([0x02, 0, 0, 0, 0, 11]);
    let mac_peer = MacAddr::new([0x02, 0, 0, 0, 0, 12]);
    let ip_client = Ipv4Addr::new(10, 44, 0, 1);
    let ip_peer = Ipv4Addr::new(10, 44, 0, 2);
    let dev_client = net.attach_port(mac_client, Arc::new(AtomicWaker::new()));
    let mut dev_peer = net.attach_port(mac_peer, Arc::new(AtomicWaker::new()));
    let mut cfg_client = NetConfig::new(ip_client, 24, ip_client);
    cfg_client.tcp.ecn_mode = EcnMode::Rfc3168;
    cfg_client.static_neighbors.push((ip_peer, mac_peer));
    let mut client_stack = NetStack::new(dev_client, cfg_client).unwrap();

    let mut connect_fut = client_stack
        .connect_tcp(SocketAddrV4::new(ip_peer, 9000), Some(41234))
        .unwrap();
    client_stack.poll_once(1_000_000);
    let mut rx = Vec::new();
    assert_eq!(dev_peer.rx_burst(&mut rx, 4), 1);
    let eth = EtherFrame::parse(&rx[0].data).unwrap();
    let ip = Ipv4Packet::parse(eth.payload, RxFrameMeta::default()).unwrap();
    let syn = TcpSegment::parse(ip.src, ip.dst, ip.payload, RxFrameMeta::default()).unwrap();
    //= references/rfc/rfc3168.txt#section-6.1.1
    //= type=test
    //# A host MUST NOT set ECT on SYN or SYN-ACK packets.
    assert_eq!(ip.ecn, None);
    assert_eq!(syn.flags, TCP_SYN | TCP_ECE | TCP_CWR);

    let bad_syn_ack = build_tcp_frame(
        Vec::new(),
        TcpFrameParams {
            dst_mac: mac_client,
            src_mac: mac_peer,
            vlan_id: None,
            src_ip: ip_peer,
            dst_ip: ip_client,
            src_port: 9000,
            dst_port: 41234,
            seq: 50_000,
            ack: syn.seq.wrapping_add(1),
            flags: TCP_SYN | TCP_ACK | TCP_ECE | TCP_CWR,
            window: 32_768,
            ip_id: 1,
            ecn: None,
            dont_fragment: true,
            options: TcpOptions {
                mss: Some(1460),
                ..TcpOptions::default()
            },
            tso_segsz: 0,
        },
        &[],
        OffloadCaps::default(),
    );
    dev_peer.tx_burst(&mut vec![bad_syn_ack]);
    client_stack.poll_once(2_000_000);
    let _stream = poll_connect(&mut connect_fut).unwrap().expect("connected");
    let tuple = TcpTuple {
        local_port: 41234,
        remote: SocketAddrV4::new(ip_peer, 9000),
    };
    assert_eq!(
        client_stack.tcp_ecn_enabled(tuple),
        Some(false),
        "SYN-ACK reflecting both ECE and CWR must disable ECN per RFC 3168 §6.1.1.2"
    );
}

#[test]
fn tcp_ecn_rfc3168_flushes_staged_ce_before_cwr_and_echoes_zwp_ce() {
    // Verifies both RFC 3168 §6.1.3 (staged CE segment is ACKed with ECE=1 before CWR clears
    // the latch) and RFC 3168 §6.1.6 (CE-marked zero-window probe echoes ECE=1).
    let net = SimNetwork::new(LinkProfile::default());
    let mac_srv = MacAddr::new([0x02, 0, 0, 0, 0, 31]);
    let mac_peer = MacAddr::new([0x02, 0, 0, 0, 0, 32]);
    let ip_srv = Ipv4Addr::new(10, 46, 0, 1);
    let ip_peer = Ipv4Addr::new(10, 46, 0, 2);

    let dev_srv = net.attach_port(mac_srv, Arc::new(AtomicWaker::new()));
    let mut dev_peer = net.attach_port(mac_peer, Arc::new(AtomicWaker::new()));
    let mut cfg_srv = NetConfig::new(ip_srv, 24, ip_srv);
    cfg_srv.tcp.ecn_mode = EcnMode::Rfc3168;
    cfg_srv.tcp.delayed_ack_ns = 40_000_000;
    cfg_srv.tcp.rx_buffer_bytes = 2048;
    cfg_srv.static_neighbors.push((ip_peer, mac_peer));
    let mut srv = NetStack::new(dev_srv, cfg_srv).unwrap();
    let listener = srv.listen_tcp(Some(8111)).unwrap();

    let send_raw = |dev: &mut SimPacketDevice,
                    seq: u32,
                    ack: u32,
                    flags: u8,
                    ecn: Option<EcnCodepoint>,
                    payload: &[u8]| {
        let frame = build_tcp_frame(
            Vec::new(),
            TcpFrameParams {
                dst_mac: mac_srv,
                src_mac: mac_peer,
                vlan_id: None,
                src_ip: ip_peer,
                dst_ip: ip_srv,
                src_port: 42001,
                dst_port: 8111,
                seq,
                ack,
                flags,
                window: 65_535,
                ip_id: 1,
                ecn,
                dont_fragment: true,
                options: TcpOptions {
                    mss: Some(1460),
                    ..TcpOptions::default()
                },
                tso_segsz: 0,
            },
            payload,
            OffloadCaps::default(),
        );
        dev.tx_burst(&mut vec![frame]);
    };

    send_raw(
        &mut dev_peer,
        2000,
        0,
        TCP_SYN | TCP_ECE | TCP_CWR,
        None,
        &[],
    );
    srv.poll_once(1_000_000);
    let mut rx = Vec::new();
    assert_eq!(dev_peer.rx_burst(&mut rx, 4), 1);
    let syn_ack = {
        let eth = EtherFrame::parse(&rx[0].data).unwrap();
        let ip = Ipv4Packet::parse(eth.payload, RxFrameMeta::default()).unwrap();
        TcpSegment::parse(ip.src, ip.dst, ip.payload, RxFrameMeta::default()).unwrap()
    };
    let srv_ack = syn_ack.seq.wrapping_add(1);
    send_raw(&mut dev_peer, 2001, srv_ack, TCP_ACK, None, &[]);
    srv.poll_once(2_000_000);
    let _accepted = poll_accept(&listener).unwrap().expect("accepted");

    let read_acks = |dev: &mut SimPacketDevice| -> Vec<(u32, bool)> {
        let mut pkts = Vec::new();
        dev.rx_burst(&mut pkts, 8);
        pkts.iter()
            .map(|p| {
                let eth = EtherFrame::parse(&p.data).unwrap();
                let ip = Ipv4Packet::parse(eth.payload, RxFrameMeta::default()).unwrap();
                //= references/rfc/rfc3168.txt#section-6.1.4
                //= type=test
                //# For the current generation of TCP congestion control algorithms, pure
                //# acknowledgement packets (e.g., packets that do not contain any
                //# accompanying data) MUST be sent with the not-ECT codepoint.
                assert_eq!(ip.ecn, None);
                let seg =
                    TcpSegment::parse(ip.src, ip.dst, ip.payload, RxFrameMeta::default()).unwrap();
                (seg.ack, (seg.flags & TCP_ECE) != 0)
            })
            .collect()
    };

    // 1. Segment 1 (1024 B, CE=1) is held by delayed ACK; Segment 2 (1024 B, CWR=1, CE=0)
    //    arrives next. RFC 3168 §6.1.3 requires flushing seg 1 with ECE=1 before clearing latch.
    send_raw(
        &mut dev_peer,
        2001,
        srv_ack,
        TCP_ACK,
        Some(EcnCodepoint::Ce),
        &[1u8; 1024],
    );
    srv.poll_once(3_000_000);
    assert!(read_acks(&mut dev_peer).is_empty());

    send_raw(
        &mut dev_peer,
        3025,
        srv_ack,
        TCP_ACK | TCP_CWR,
        Some(EcnCodepoint::Ect0),
        &[2u8; 1024],
    );
    srv.poll_once(4_000_000);
    //= references/rfc/rfc3168.txt#section-6.1.3
    //= type=test
    //# After a TCP receiver sends an ACK packet with the ECN-Echo bit set,
    //# that TCP receiver continues to set the ECN-Echo flag in all the ACK
    //# packets it sends (whether they acknowledge CE data packets or non-CE
    //# data packets) until it receives a CWR packet (a packet with the CWR
    //# flag set).
    let acks = read_acks(&mut dev_peer);
    assert_eq!(acks, vec![(3025, true)]);

    // 2. Receive ring is now full (2048 / 2048 B -> RCV.WND == 0) and ecn_ce_echo == false.
    //    A 1-byte ZWP carrying CE=1 MUST echo ECE=1 in its immediate window-probe ACK.
    send_raw(
        &mut dev_peer,
        4049,
        srv_ack,
        TCP_ACK,
        Some(EcnCodepoint::Ce),
        &[0x99u8],
    );
    srv.poll_once(5_000_000);
    //= references/rfc/rfc3168.txt#section-6.1.6
    //= type=test
    //# Therefore, if
    //# a window probe arrives with the CE codepoint set, then the receiver
    //# SHOULD respond to the ECN indications.
    let zwp_acks = read_acks(&mut dev_peer);
    assert_eq!(
        zwp_acks,
        vec![(4049, true)],
        "CE-marked zero-window probe must echo ECE=1 per RFC 3168 §6.1.6"
    );
}

#[test]
fn tcp_ecn_single_ce_mark_reduces_cwnd_only_once_per_window() {
    struct CountingCubic {
        inner: Cubic,
        ecn_cuts: Arc<AtomicUsize>,
    }

    impl CongestionControl for CountingCubic {
        fn cwnd(&self) -> u32 {
            self.inner.cwnd()
        }
        fn ssthresh(&self) -> u32 {
            self.inner.ssthresh()
        }
        fn on_ack(&mut self, acked_bytes: u32, rtt_ns: Option<u64>, now_ns: u64) {
            self.inner.on_ack(acked_bytes, rtt_ns, now_ns);
        }
        fn on_ecn(&mut self, feedback: EcnAckFeedback) -> bool {
            let cut = self.inner.on_ecn(feedback);
            if cut {
                self.ecn_cuts.fetch_add(1, Ordering::Relaxed);
            }
            cut
        }
        fn on_congestion_event(&mut self, now_ns: u64) {
            self.inner.on_congestion_event(now_ns);
        }
        fn on_rto(&mut self, now_ns: u64) {
            self.inner.on_rto(now_ns);
        }
        fn on_spurious_retransmit(&mut self) {
            self.inner.on_spurious_retransmit();
        }
        fn on_mss_change(&mut self, new_mss: u32) {
            self.inner.on_mss_change(new_mss);
        }
    }

    let ecn_cuts = Arc::new(AtomicUsize::new(0));
    let net = SimNetwork::new(LinkProfile::default());
    let mac_c = MacAddr::new([0x02, 0, 0, 0, 0, 41]);
    let mac_p = MacAddr::new([0x02, 0, 0, 0, 0, 42]);
    let ip_c = Ipv4Addr::new(10, 47, 0, 1);
    let ip_p = Ipv4Addr::new(10, 47, 0, 2);

    let dev_c = net.attach_port(mac_c, Arc::new(AtomicWaker::new()));
    let mut dev_p = net.attach_port(mac_p, Arc::new(AtomicWaker::new()));
    let mut cfg_c = NetConfig::new(ip_c, 24, ip_c);
    cfg_c.tcp.ecn_mode = EcnMode::Rfc3168;
    let cuts_clone = Arc::clone(&ecn_cuts);
    cfg_c.tcp.cc_factory = Some(Arc::new(move |mss, max_cwnd| {
        Box::new(CountingCubic {
            inner: Cubic::new(mss, max_cwnd),
            ecn_cuts: Arc::clone(&cuts_clone),
        })
    }));
    cfg_c.static_neighbors.push((ip_p, mac_p));
    let mut client = NetStack::new(dev_c, cfg_c).unwrap();

    let mut connect_fut = client
        .connect_tcp(SocketAddrV4::new(ip_p, 8112), None)
        .unwrap();
    client.poll_once(1_000_000);
    let mut rx = Vec::new();
    assert_eq!(dev_p.rx_burst(&mut rx, 4), 1);
    let syn = {
        let eth = EtherFrame::parse(&rx[0].data).unwrap();
        let ip = Ipv4Packet::parse(eth.payload, RxFrameMeta::default()).unwrap();
        TcpSegment::parse(ip.src, ip.dst, ip.payload, RxFrameMeta::default()).unwrap()
    };
    let c_port = syn.src_port;
    let send_peer = |dev: &mut SimPacketDevice, seq: u32, ack: u32, flags: u8| {
        let frame = build_tcp_frame(
            Vec::new(),
            TcpFrameParams {
                dst_mac: mac_c,
                src_mac: mac_p,
                vlan_id: None,
                src_ip: ip_p,
                dst_ip: ip_c,
                src_port: 8112,
                dst_port: c_port,
                seq,
                ack,
                flags,
                window: 65_535,
                ip_id: 1,
                ecn: None,
                dont_fragment: true,
                options: TcpOptions {
                    mss: Some(1460),
                    ..TcpOptions::default()
                },
                tso_segsz: 0,
            },
            &[],
            OffloadCaps::default(),
        );
        dev.tx_burst(&mut vec![frame]);
    };

    // Complete RFC 3168 ECN handshake.
    send_peer(
        &mut dev_p,
        5000,
        syn.seq.wrapping_add(1),
        TCP_SYN | TCP_ACK | TCP_ECE,
    );
    client.poll_once(2_000_000);
    let mut c_stream = poll_connect(&mut connect_fut).unwrap().expect("connected");
    rx.clear();
    let _ = dev_p.rx_burst(&mut rx, 4); // drain handshake ACK

    // Queue 4 MSS segments into a single initial flight.
    let flight = vec![0x7au8; 4 * 1448];
    assert_eq!(
        poll_stream_write(&mut c_stream, &flight).unwrap(),
        Some(flight.len())
    );
    client.poll_once(3_000_000);
    rx.clear();
    let seg_count = dev_p.rx_burst(&mut rx, 16);
    assert!(seg_count >= 2);
    let mut seg_ends: Vec<u32> = rx
        .iter()
        .map(|p| {
            let eth = EtherFrame::parse(&p.data).unwrap();
            let ip = Ipv4Packet::parse(eth.payload, RxFrameMeta::default()).unwrap();
            let seg =
                TcpSegment::parse(ip.src, ip.dst, ip.payload, RxFrameMeta::default()).unwrap();
            seg.seq.wrapping_add(seg.payload.len() as u32)
        })
        .collect();
    seg_ends.sort_by(|&a, &b| {
        if a == b {
            std::cmp::Ordering::Equal
        } else if SeqNum(a).lt(SeqNum(b)) {
            std::cmp::Ordering::Less
        } else {
            std::cmp::Ordering::Greater
        }
    });
    let flight_end = *seg_ends.last().unwrap();

    // Every pre-CWR ACK across the entire flight (including SEG.ACK == flight_end == recover)
    // carries ECE=1 per RFC 3168 §6.1.3; sender MUST reduce cwnd only ONCE for this window.
    let mut now_ns = 4_000_000u64;
    for end_seq in seg_ends {
        send_peer(&mut dev_p, 5001, end_seq, TCP_ACK | TCP_ECE);
        client.poll_once(now_ns);
        now_ns += 500_000;
    }
    assert_eq!(
        ecn_cuts.load(Ordering::Relaxed),
        1,
        "pre-CWR ECE=1 ACKs up to and including SEG.ACK == recover must cause exactly one cwnd cut"
    );

    // Send a new segment (carrying CWR=1) and acknowledge it with ECE=1 -> new window triggers cut #2.
    assert_eq!(
        poll_stream_write(&mut c_stream, &[0x8bu8; 1448]).unwrap(),
        Some(1448)
    );
    client.poll_once(now_ns);
    rx.clear();
    assert_eq!(dev_p.rx_burst(&mut rx, 8), 1);
    let cwr_seg = {
        let eth = EtherFrame::parse(&rx[0].data).unwrap();
        let ip = Ipv4Packet::parse(eth.payload, RxFrameMeta::default()).unwrap();
        TcpSegment::parse(ip.src, ip.dst, ip.payload, RxFrameMeta::default()).unwrap()
    };
    //= references/rfc/rfc3168.txt#section-6.1.2
    //= type=test
    //# When the TCP data sender is ready to set the CWR bit after reducing
    //# the congestion window, it SHOULD set the CWR bit only on the first
    //# new data packet that it transmits.
    assert_ne!(
        cwr_seg.flags & TCP_CWR,
        0,
        "post-ECE segment must carry CWR=1"
    );
    //= references/rfc/rfc6675.txt#section-5
    //= type=test
    //# An incoming cumulative ACK for a sequence number greater than
    //# RecoveryPoint signals the end of loss recovery, and the loss
    //# recovery phase MUST be terminated.
    let post_cwr_end = cwr_seg.seq.wrapping_add(cwr_seg.payload.len() as u32);
    assert!(SeqNum(post_cwr_end).gt(SeqNum(flight_end)));
    send_peer(&mut dev_p, 5001, post_cwr_end, TCP_ACK | TCP_ECE);
    client.poll_once(now_ns + 500_000);
    assert_eq!(
        ecn_cuts.load(Ordering::Relaxed),
        2,
        "ECE=1 acknowledging post-CWR data (SEG.ACK > recover) must trigger the next window's cut"
    );
}

#[test]
fn tcp_dctcp_receiver_emits_accurate_ece_transitions_with_delayed_ack() {
    let net = SimNetwork::new(LinkProfile::default());
    let mac_srv = MacAddr::new([0x02, 0, 0, 0, 0, 21]);
    let mac_peer = MacAddr::new([0x02, 0, 0, 0, 0, 22]);
    let ip_srv = Ipv4Addr::new(10, 45, 0, 1);
    let ip_peer = Ipv4Addr::new(10, 45, 0, 2);

    let dev_srv = net.attach_port(mac_srv, Arc::new(AtomicWaker::new()));
    let mut dev_peer = net.attach_port(mac_peer, Arc::new(AtomicWaker::new()));

    let mut cfg_srv = NetConfig::new(ip_srv, 24, ip_srv);
    cfg_srv.tcp.ecn_mode = EcnMode::Dctcp;
    cfg_srv.tcp.delayed_ack_ns = 40_000_000;
    cfg_srv.static_neighbors.push((ip_peer, mac_peer));
    let mut srv = NetStack::new(dev_srv, cfg_srv).unwrap();
    let listener = srv.listen_tcp(Some(8110)).unwrap();

    let send_raw = |dev: &mut SimPacketDevice,
                    seq: u32,
                    ack: u32,
                    flags: u8,
                    ecn: Option<EcnCodepoint>,
                    payload: &[u8]| {
        let frame = build_tcp_frame(
            Vec::new(),
            TcpFrameParams {
                dst_mac: mac_srv,
                src_mac: mac_peer,
                vlan_id: None,
                src_ip: ip_peer,
                dst_ip: ip_srv,
                src_port: 42000,
                dst_port: 8110,
                seq,
                ack,
                flags,
                window: 65_535,
                ip_id: 1,
                ecn,
                dont_fragment: true,
                options: TcpOptions {
                    mss: Some(1460),
                    ..TcpOptions::default()
                },
                tso_segsz: 0,
            },
            payload,
            OffloadCaps::default(),
        );
        dev.tx_burst(&mut vec![frame]);
    };

    // 1. Complete ECN-negotiated handshake (SYN with ECE+CWR -> SYN-ACK with ECE -> ACK).
    send_raw(
        &mut dev_peer,
        1000,
        0,
        TCP_SYN | TCP_ECE | TCP_CWR,
        Some(EcnCodepoint::Ect0),
        &[],
    );
    srv.poll_once(1_000_000);
    let mut rx = Vec::new();
    assert_eq!(dev_peer.rx_burst(&mut rx, 4), 1);
    let syn_ack = {
        let eth = EtherFrame::parse(&rx[0].data).unwrap();
        let ip = Ipv4Packet::parse(eth.payload, RxFrameMeta::default()).unwrap();
        //= references/rfc/rfc8257.txt#section-3.6
        //= type=test
        //# Hence, for DCTCP connections, the sender SHOULD set
        //# ECT for SYN, SYN-ACK, and RST packets.
        assert_eq!(ip.ecn, Some(EcnCodepoint::Ect0));
        TcpSegment::parse(ip.src, ip.dst, ip.payload, RxFrameMeta::default()).unwrap()
    };
    assert_eq!(syn_ack.flags, TCP_SYN | TCP_ACK | TCP_ECE);
    let srv_ack_num = syn_ack.seq.wrapping_add(1);
    send_raw(&mut dev_peer, 1001, srv_ack_num, TCP_ACK, None, &[]);
    srv.poll_once(2_000_000);
    let _accepted = poll_accept(&listener).unwrap().expect("accepted");

    let parse_acks = |dev: &mut SimPacketDevice| -> Vec<(u32, bool)> {
        let mut pkts = Vec::new();
        dev.rx_burst(&mut pkts, 8);
        pkts.iter()
            .map(|p| {
                let eth = EtherFrame::parse(&p.data).unwrap();
                let ip = Ipv4Packet::parse(eth.payload, RxFrameMeta::default()).unwrap();
                let seg =
                    TcpSegment::parse(ip.src, ip.dst, ip.payload, RxFrameMeta::default()).unwrap();
                (seg.ack, (seg.flags & TCP_ECE) != 0)
            })
            .collect()
    };

    // 2. Segment 1 (1000B, ECT(0), CE=0): held by delayed ACK (`DCTCP.CE == false`).
    send_raw(
        &mut dev_peer,
        1001,
        srv_ack_num,
        TCP_ACK,
        Some(EcnCodepoint::Ect0),
        &[1u8; 1000],
    );
    srv.poll_once(3_000_000);
    assert!(parse_acks(&mut dev_peer).is_empty());

    // 3. Segment 2 (1000B, CE=1): transition false -> true flushes ACK for seg 1 with ECE=0,
    //    then immediately ACKs seg 2 with ECE=1 (RFC 8257 §3.2).
    send_raw(
        &mut dev_peer,
        2001,
        srv_ack_num,
        TCP_ACK,
        Some(EcnCodepoint::Ce),
        &[2u8; 1000],
    );
    srv.poll_once(4_000_000);
    //= references/rfc/rfc8257.txt#section-3.2
    //= type=test
    //# When sending an ACK,
    //# the ECE flag MUST be set if and only if DCTCP.CE is true.
    assert_eq!(parse_acks(&mut dev_peer), vec![(2001, false), (3001, true)]);

    // 4. Segment 3 (1000B, CE=1): same state (`DCTCP.CE == true`), delayed ACK held.
    send_raw(
        &mut dev_peer,
        3001,
        srv_ack_num,
        TCP_ACK | TCP_CWR,
        Some(EcnCodepoint::Ce),
        &[3u8; 1000],
    );
    srv.poll_once(5_000_000);
    //= references/rfc/rfc5681.txt#section-4.2
    //= type=test
    //# Specifically, an ACK SHOULD be
    //# generated for at least every second full-sized segment, and MUST be
    //# generated within 500 ms of the arrival of the first unacknowledged
    //# packet.
    assert!(parse_acks(&mut dev_peer).is_empty());

    // 5. Segment 4 (1000B, CE=0): transition true -> false flushes ACK for seg 3 with ECE=1,
    //    then immediately ACKs seg 4 with ECE=0!
    send_raw(
        &mut dev_peer,
        4001,
        srv_ack_num,
        TCP_ACK,
        Some(EcnCodepoint::Ect0),
        &[4u8; 1000],
    );
    srv.poll_once(6_000_000);
    assert_eq!(parse_acks(&mut dev_peer), vec![(4001, true), (5001, false)]);
}

#[test]
fn tcp_sack_rack_tlp_sustains_goodput_under_five_percent_loss_and_reordering() {
    let profile = LinkProfile::default()
        .with_latency_ns(500_000) // 1 ms base RTT
        .with_bandwidth_bps(200_000_000) // 200 Mbps path
        .with_loss_ppm(50_000) // 5% random packet loss
        .with_reorder_ppm(150_000) // 15% multi-path reordering
        .with_seed(0x0505_CAFE_1234_5678);
    let (net, mut client_stack, mut server_stack, _ip_c, ip_s) = build_pair(
        profile,
        |c| {
            c.tcp.tx_buffer_bytes = 1024 * 1024;
            c.tcp.rx_buffer_bytes = 1024 * 1024;
            c.tcp.delayed_ack_ns = 5_000_000;
        },
        |c| {
            c.tcp.tx_buffer_bytes = 1024 * 1024;
            c.tcp.rx_buffer_bytes = 1024 * 1024;
            c.tcp.delayed_ack_ns = 5_000_000;
        },
    );

    let listener = server_stack.listen_tcp(Some(8120)).unwrap();
    let mut connect_fut = client_stack
        .connect_tcp(SocketAddrV4::new(ip_s, 8120), None)
        .unwrap();
    let mut now_ns = 0u64;
    let (mut c_stream, mut s_stream, _) = handshake_pair(
        &net,
        &mut client_stack,
        &mut server_stack,
        &listener,
        &mut connect_fut,
        &mut now_ns,
        (1_000_000, 4000),
    );

    let transfer_start_ns = now_ns;
    net.reset_stats();
    let payload: Vec<u8> = (0..512 * 1024u32)
        .map(|i| (i.wrapping_mul(131).wrapping_add(7) & 0xff) as u8)
        .collect();
    let mut sent = 0usize;
    let mut received = Vec::with_capacity(payload.len());

    // Event-driven deterministic stepping up to a 1.5 s simulated budget.
    let max_sim_ns = transfer_start_ns + 1_500_000_000;
    while received.len() < payload.len() && now_ns < max_sim_ns {
        if sent < payload.len()
            && let Some(n) = poll_stream_write(&mut c_stream, &payload[sent..]).unwrap()
        {
            sent += n;
        }
        step_pair(&net, &mut client_stack, &mut server_stack, now_ns);
        let _ = poll_stream_read(&mut s_stream, &mut received).unwrap();
        if received.len() == payload.len() {
            break;
        }
        if client_stack.has_pending_tcp_tx() || server_stack.has_pending_tcp_tx() {
            now_ns += 50_000;
            continue;
        }
        let next_ev = [
            net.next_delivery_ns(),
            client_stack.next_tcp_timer_deadline_ns(),
            server_stack.next_tcp_timer_deadline_ns(),
        ]
        .into_iter()
        .flatten()
        .min();
        now_ns = match next_ev {
            Some(t) if t > now_ns => t,
            _ => now_ns + 100_000,
        };
    }

    let elapsed_ns = now_ns.saturating_sub(transfer_start_ns);
    let goodput_mbps = (payload.len() as f64 * 8.0) / (elapsed_ns as f64 / 1_000.0);
    assert_eq!(
        received.len(),
        payload.len(),
        "512 KiB transfer under 5% loss + 15% reordering stalled after {} ms (got {} / {})",
        elapsed_ns / 1_000_000,
        received.len(),
        payload.len()
    );
    assert_eq!(received, payload);
    assert!(
        elapsed_ns < 500_000_000,
        "expected SACK+RACK-TLP goodput without RTO collapse (< 500 ms), took {} ms ({goodput_mbps:.2} Mbps)",
        elapsed_ns / 1_000_000
    );
    assert!(
        goodput_mbps >= 10.0,
        "expected >= 10 Mbps goodput under 5% loss + 15% reordering on 1 ms RTT, got {goodput_mbps:.2} Mbps"
    );
}

#[derive(Debug)]
struct IncastRunSummary {
    stats: SimStats,
    completion_ns: u64,
    p99_flow_completion_ns: u64,
}

fn run_many_to_one_incast(
    sender_count: usize,
    bytes_per_sender: usize,
    profile: LinkProfile,
    configure_tcp: impl Fn(&mut TcpConfig),
) -> IncastRunSummary {
    let net = SimNetwork::new(profile);
    let rx_mac = MacAddr::new([0x02, 0, 0, 0, 0x01, 0x01]);
    let rx_ip = Ipv4Addr::new(10, 88, 0, 1);

    let mut rx_cfg = NetConfig::new(rx_ip, 24, rx_ip);
    rx_cfg.tcp.rx_buffer_bytes = 2 * 1024 * 1024;
    rx_cfg.tcp.tx_buffer_bytes = 512 * 1024;
    rx_cfg.tcp.delayed_ack_ns = 100_000;
    configure_tcp(&mut rx_cfg.tcp);

    let mut senders = Vec::with_capacity(sender_count);
    let mut sender_ips = Vec::with_capacity(sender_count);
    for i in 0..sender_count {
        let mac = MacAddr::new([0x02, 0, 0, 0, 0x02, (i + 1) as u8]);
        let ip = Ipv4Addr::new(10, 88, 0, (i + 10) as u8);
        rx_cfg.static_neighbors.push((ip, mac));
        let mut cfg = NetConfig::new(ip, 24, ip);
        cfg.static_neighbors.push((rx_ip, rx_mac));
        cfg.tcp.tx_buffer_bytes = 512 * 1024;
        cfg.tcp.rx_buffer_bytes = 256 * 1024;
        cfg.tcp.delayed_ack_ns = 1_000_000;
        configure_tcp(&mut cfg.tcp);
        let dev = net.attach_port(mac, Arc::new(AtomicWaker::new()));
        senders.push(NetStack::new(dev, cfg).unwrap());
        sender_ips.push(ip);
    }

    let rx_dev = net.attach_port(rx_mac, Arc::new(AtomicWaker::new()));
    let mut receiver = NetStack::new(rx_dev, rx_cfg).unwrap();
    let listener = receiver.listen_tcp(Some(9000)).unwrap();

    // Establish all N connections concurrently.
    let mut connect_futs: Vec<Option<DpdkTcpConnect>> = senders
        .iter_mut()
        .map(|s| Some(s.connect_tcp(SocketAddrV4::new(rx_ip, 9000), None).unwrap()))
        .collect();
    let mut client_streams: Vec<Option<DpdkTcpStream>> = (0..sender_count).map(|_| None).collect();
    let mut server_streams: Vec<DpdkTcpStream> = Vec::with_capacity(sender_count);

    let mut now_ns = 0u64;
    while client_streams.iter().any(Option::is_none) || server_streams.len() < sender_count {
        net.advance(now_ns);
        receiver.poll_once(now_ns);
        for s in &mut senders {
            s.poll_once(now_ns);
        }
        for i in 0..sender_count {
            if client_streams[i].is_none()
                && let Some(fut) = connect_futs[i].as_mut()
                && let Some(stream) = poll_connect(fut).unwrap()
            {
                client_streams[i] = Some(stream);
                connect_futs[i] = None;
            }
        }
        while let Some((stream, _)) = poll_accept(&listener).unwrap() {
            server_streams.push(stream);
        }
        now_ns += 100_000;
        assert!(now_ns < 500_000_000, "incast handshake timed out");
    }

    let mut client_streams: Vec<DpdkTcpStream> =
        client_streams.into_iter().map(Option::unwrap).collect();
    // Reset stats after handshake so queue metrics measure the data incast burst exclusively.
    net.reset_stats();
    let burst_start_ns = now_ns;

    let payloads: Vec<Vec<u8>> = (0..sender_count)
        .map(|idx| {
            (0..bytes_per_sender)
                .map(|j| ((idx * 37 + j * 13) & 0xff) as u8)
                .collect()
        })
        .collect();
    let mut sent = vec![0usize; sender_count];
    let mut rx_bufs: Vec<Vec<u8>> = (0..sender_count)
        .map(|_| Vec::with_capacity(bytes_per_sender))
        .collect();
    let mut flow_done_ns: Vec<Option<u64>> = vec![None; sender_count];
    let mut sender_by_port = HashMap::new();
    for (idx, s) in client_streams.iter().enumerate() {
        sender_by_port.insert((sender_ips[idx], s.local_addr().port()), idx);
    }

    let max_sim_ns = burst_start_ns + 5_000_000_000;
    while flow_done_ns.iter().any(Option::is_none) && now_ns < max_sim_ns {
        for i in 0..sender_count {
            if sent[i] < bytes_per_sender
                && let Some(n) =
                    poll_stream_write(&mut client_streams[i], &payloads[i][sent[i]..]).unwrap()
            {
                sent[i] += n;
            }
        }
        net.advance(now_ns);
        for s in &mut senders {
            s.poll_once(now_ns);
        }
        receiver.poll_once(now_ns);

        for s in &mut server_streams {
            let key = (*s.peer_addr().ip(), s.peer_addr().port());
            let idx = sender_by_port[&key];
            if flow_done_ns[idx].is_none() {
                let _ = poll_stream_read(s, &mut rx_bufs[idx]).unwrap();
                if rx_bufs[idx].len() == bytes_per_sender {
                    flow_done_ns[idx] = Some(now_ns.saturating_sub(burst_start_ns));
                }
            }
        }
        if flow_done_ns.iter().all(Option::is_some) {
            break;
        }

        let has_pending =
            receiver.has_pending_tcp_tx() || senders.iter().any(NetStack::has_pending_tcp_tx);
        if has_pending {
            now_ns += 25_000;
            continue;
        }
        let next_ev = net
            .next_delivery_ns()
            .into_iter()
            .chain(receiver.next_tcp_timer_deadline_ns())
            .chain(
                senders
                    .iter()
                    .filter_map(NetStack::next_tcp_timer_deadline_ns),
            )
            .min();
        now_ns = match next_ev {
            Some(t) if t > now_ns => t,
            _ => now_ns + 50_000,
        };
    }

    for i in 0..sender_count {
        assert_eq!(
            rx_bufs[i], payloads[i],
            "sender {i} payload mismatch or incomplete in incast simulation"
        );
    }

    let mut done_times: Vec<u64> = flow_done_ns.into_iter().map(Option::unwrap).collect();
    done_times.sort_unstable();
    let p99 = *done_times.last().unwrap();
    IncastRunSummary {
        stats: net
            .port_stats(rx_mac)
            .expect("receiver bottleneck port stats must exist"),
        completion_ns: now_ns.saturating_sub(burst_start_ns),
        p99_flow_completion_ns: p99,
    }
}

#[test]
fn tcp_many_to_one_incast_swift_and_dctcp_bound_queue_and_tail_latency_vs_cubic() {
    // 8 concurrent senders converging onto 1 receiver through a 100 Mbps, 500 us base RTT
    // bottleneck with a shallow 48 KiB switch buffer (768 KiB total burst).
    let sender_count = 8;
    let bytes_per_sender = 96 * 1024;

    let base_profile = LinkProfile::default()
        .with_latency_ns(250_000) // 500 us RTT
        .with_bandwidth_bps(100_000_000) // 100 Mbps shared bottleneck
        .with_max_queue_bytes(48 * 1024); // shallow 48 KiB buffer

    // 1. Baseline: RFC 9438 CUBIC on drop-tail shallow buffer.
    let cubic = run_many_to_one_incast(sender_count, bytes_per_sender, base_profile, |cfg| {
        cfg.ecn_mode = EcnMode::Disabled;
        cfg.cc_factory = Some(Cubic::factory());
    });

    // 2. RFC 8257 DCTCP with 12 KiB switch ECN CE marking threshold.
    let dctcp_profile = base_profile.with_ecn_mark_threshold_bytes(12 * 1024);
    let dctcp = run_many_to_one_incast(sender_count, bytes_per_sender, dctcp_profile, |cfg| {
        *cfg = cfg.clone().with_dctcp(DctcpConfig::default());
    });

    // 3. Swift delay-based CC WITHOUT switch ECN/PFC (`ecn_mark_threshold_bytes == 0`).
    let swift_cfg = SwiftConfig::default()
        .with_base_target_delay_ns(500_000)
        .with_flow_scaling(400_000, 0.1, 64.0)
        .with_aimd(1.0, 0.8, 0.5);
    let swift = run_many_to_one_incast(sender_count, bytes_per_sender, base_profile, |cfg| {
        cfg.ecn_mode = EcnMode::Disabled;
        *cfg = cfg.clone().with_swift(swift_cfg);
    });

    // DCTCP must trigger switch ECN CE marks and drastically reduce queue depth & drops vs CUBIC.
    assert!(
        dctcp.stats.ecn_ce_marks > 0,
        "DCTCP must receive switch ECN CE marks during incast"
    );
    assert!(
        dctcp.stats.avg_queue_bytes() < cubic.stats.avg_queue_bytes(),
        "DCTCP avg queue ({}) should be lower than CUBIC ({})",
        dctcp.stats.avg_queue_bytes(),
        cubic.stats.avg_queue_bytes()
    );
    assert!(
        dctcp.stats.queue_drops < cubic.stats.queue_drops,
        "DCTCP queue drops ({}) should be lower than CUBIC ({})",
        dctcp.stats.queue_drops,
        cubic.stats.queue_drops
    );

    // Swift must keep queue occupancy, queueing delay, and drops dramatically lower than CUBIC
    // without relying on switch ECN at all.
    assert_eq!(swift.stats.ecn_ce_marks, 0);
    assert!(
        swift.stats.avg_queue_bytes() < cubic.stats.avg_queue_bytes(),
        "Swift avg queue ({}) should be lower than CUBIC ({})",
        swift.stats.avg_queue_bytes(),
        cubic.stats.avg_queue_bytes()
    );
    assert!(
        swift.stats.avg_queueing_delay_ns() < cubic.stats.avg_queueing_delay_ns(),
        "Swift avg queueing delay ({} us) should be lower than CUBIC ({} us)",
        swift.stats.avg_queueing_delay_ns() / 1_000,
        cubic.stats.avg_queueing_delay_ns() / 1_000
    );
    assert!(
        swift.stats.queue_drops <= cubic.stats.queue_drops,
        "Swift queue drops ({}) should not exceed CUBIC ({})",
        swift.stats.queue_drops,
        cubic.stats.queue_drops
    );
    assert!(
        dctcp.p99_flow_completion_ns < cubic.p99_flow_completion_ns
            && swift.p99_flow_completion_ns < cubic.p99_flow_completion_ns,
        "both DCTCP ({} ms) and Swift ({} ms) should beat CUBIC ({} ms) tail completion under shallow-buffer incast",
        dctcp.p99_flow_completion_ns / 1_000_000,
        swift.p99_flow_completion_ns / 1_000_000,
        cubic.p99_flow_completion_ns / 1_000_000
    );
    // Keep completion_ns meaningfully observed.
    assert!(cubic.completion_ns > 0 && dctcp.completion_ns > 0 && swift.completion_ns > 0);
}

#[test]
fn tcp_ephemeral_port_spread_visits_full_slice_and_flips_parity() {
    let net = SimNetwork::new(LinkProfile::default());
    let dev = net.attach_port(
        MacAddr::new([0x02, 0, 0, 0, 0, 91]),
        Arc::new(AtomicWaker::new()),
    );
    let mut cfg = NetConfig::new(Ipv4Addr::new(10, 60, 0, 1), 24, Ipv4Addr::new(10, 60, 0, 1));
    cfg.ephemeral_ports = 40_000..=40_063;
    cfg.tcp = cfg.tcp.with_ephemeral_port_spread(7, 19);
    let mut stack = NetStack::new(dev, cfg).unwrap();

    let remote = SocketAddrV4::new(Ipv4Addr::new(10, 60, 0, 2), 8443);
    let mut allocated = Vec::new();
    let mut held = Vec::new();
    for _ in 0..64 {
        let fut = stack.connect_tcp(remote, None).unwrap();
        allocated.push(fut.local_addr().unwrap().port());
        held.push(fut);
    }
    assert_eq!(allocated[0], 40_007);
    let unique: HashSet<u16> = allocated.iter().copied().collect();
    assert_eq!(
        unique.len(),
        64,
        "coprime stride must visit every port in slice exactly once"
    );
    // Every consecutive allocation must flip LSB parity when stride is odd and no wrap occurs.
    let flips = allocated
        .windows(2)
        .filter(|w| (w[0] & 1) != (w[1] & 1))
        .count();
    assert!(
        flips >= 60,
        "odd coprime stride must flip port parity (flips={flips})"
    );
    // Slice is now full.
    assert!(matches!(
        stack.connect_tcp(remote, None),
        Err(AioductDpdkNetError::EphemeralPortsExhausted)
    ));
}

//= references/rfc/rfc6298.txt#section-5
//= type=test
//# (5.2) When all outstanding data has been acknowledged, turn off the
//#       retransmission timer.
//
//= references/rfc/rfc6298.txt#section-5
//= type=test
//# (5.3) When an ACK is received that acknowledges new data, restart the
//#       retransmission timer so that it will expire after RTO seconds
//#       (for the current value of RTO).
#[test]
fn tcp_conn_and_worker_stats_track_rtt_bytes_retransmits_and_ecn() {
    let (net, mut client_stack, mut server_stack, _ip_c, ip_s) = build_pair(
        LinkProfile::default()
            .with_latency_ns(1_000_000) // 2 ms RTT
            .with_bandwidth_bps(40_000_000)
            .with_ecn_mark_threshold_bytes(2 * 1024)
            .with_loss_ppm(20_000)
            .with_seed(0x57a7_5001),
        |c| {
            c.tcp.ecn_mode = EcnMode::Rfc3168;
        },
        |c| {
            c.tcp.ecn_mode = EcnMode::Rfc3168;
        },
    );
    let listener = server_stack.listen_tcp(Some(8199)).unwrap();
    let mut connect_fut = client_stack
        .connect_tcp(SocketAddrV4::new(ip_s, 8199), None)
        .unwrap();
    let mut now_ns = 0u64;
    let (mut c_stream, mut s_stream, _) = handshake_pair(
        &net,
        &mut client_stack,
        &mut server_stack,
        &listener,
        &mut connect_fut,
        &mut now_ns,
        (500_000, 400),
    );

    let payload: Vec<u8> = (0..64 * 1024u32).map(|i| (i & 0xff) as u8).collect();
    let got = transfer_bytes(
        &net,
        (&mut client_stack, &mut server_stack),
        (&mut c_stream, &mut s_stream),
        &payload,
        &mut now_ns,
        (500_000, 8000),
    );
    assert_eq!(got, payload);
    // Advance past delayed-ACK timeout so the final tail-segment ACK reaches the client.
    for _ in 0..120 {
        now_ns += 500_000;
        net.advance(now_ns);
        client_stack.poll_once(now_ns);
        server_stack.poll_once(now_ns);
    }

    let c_stats = c_stream.stats();
    let s_stats = s_stream.stats();
    assert!(
        c_stats.srtt_ns >= 1_500_000,
        "client SRTT should reflect >=2ms RTT: {c_stats:?}"
    );
    assert!(c_stats.min_rtt_ns > 0 && c_stats.min_rtt_ns <= c_stats.srtt_ns);
    assert_eq!(c_stats.tx_bytes, payload.len() as u64);
    assert_eq!(s_stats.rx_bytes, payload.len() as u64);
    assert!(
        c_stats.retransmits > 0,
        "2% loss must increment retransmit counter"
    );
    assert!(
        c_stats.ecn_ce_events > 0,
        "ECN threshold must increment ECN CE counter"
    );
    assert!(c_stats.cwnd_bytes >= 1448);
    assert_eq!(
        c_stats.in_flight_bytes, 0,
        "all bytes should be acknowledged after settle"
    );

    let agg = client_stack.tcp_worker_stats();
    assert_eq!(agg.active_connections, 1);
    assert_eq!(agg.rtt_sampled_connections, 1);
    assert_eq!(agg.min_srtt_ns, c_stats.srtt_ns);
    assert_eq!(agg.avg_srtt_ns, c_stats.srtt_ns);
    assert_eq!(agg.max_srtt_ns, c_stats.srtt_ns);
    assert_eq!(agg.total_tx_bytes, payload.len() as u64);
    assert_eq!(agg.total_retransmits, c_stats.retransmits);
    assert_eq!(agg.total_ecn_ce_events, c_stats.ecn_ce_events);

    // Stop polling the network/server (simulating a path blackhole) and push fresh data to
    // verify `in_flight_bytes` and `rto_timeouts`, then shut down and confirm `worker_stats()`
    // counters remain strictly monotonic.
    let mut noop_cx = Context::from_waker(Waker::noop());
    let _ = Pin::new(&mut c_stream).poll_write(&mut noop_cx, &[0xAB; 2048]);
    now_ns += 500_000;
    client_stack.poll_once(now_ns);
    assert!(
        c_stream.stats().in_flight_bytes > 0,
        "unacked payload must appear in in_flight_bytes"
    );

    for _ in 0..1000 {
        now_ns += 1_000_000;
        client_stack.poll_once(now_ns);
        if c_stream.stats().rto_timeouts > 0 {
            break;
        }
    }
    let after_rto = c_stream.stats();
    assert!(
        after_rto.rto_timeouts > 0,
        "blackholed segment must increment rto_timeouts: {after_rto:?}"
    );
    let agg_before_close = client_stack.tcp_worker_stats();
    assert!(agg_before_close.total_rto_timeouts >= after_rto.rto_timeouts);

    client_stack.shutdown_tcp();
    let agg_after_close = client_stack.tcp_worker_stats();
    assert_eq!(agg_after_close.active_connections, 0);
    assert_eq!(agg_after_close.rtt_sampled_connections, 0);
    assert_eq!(agg_after_close.min_srtt_ns, 0);
    assert_eq!(agg_after_close.avg_srtt_ns, 0);
    assert_eq!(agg_after_close.max_srtt_ns, 0);
    assert!(agg_after_close.total_tx_bytes >= agg_before_close.total_tx_bytes);
    assert!(agg_after_close.total_retransmits >= agg_before_close.total_retransmits);
    assert!(agg_after_close.total_ecn_ce_events >= agg_before_close.total_ecn_ce_events);
    assert!(agg_after_close.total_rto_timeouts >= agg_before_close.total_rto_timeouts);
}

#[test]
fn tcp_non_sack_peer_receives_immediate_dupack_without_sack_option() {
    let net = SimNetwork::new(LinkProfile::default());
    let mac_srv = MacAddr::new([0x02, 0, 0, 0, 0, 51]);
    let mac_peer = MacAddr::new([0x02, 0, 0, 0, 0, 52]);
    let ip_srv = Ipv4Addr::new(10, 48, 0, 1);
    let ip_peer = Ipv4Addr::new(10, 48, 0, 2);

    let dev_srv = net.attach_port(mac_srv, Arc::new(AtomicWaker::new()));
    let mut dev_peer = net.attach_port(mac_peer, Arc::new(AtomicWaker::new()));
    let mut cfg_srv = NetConfig::new(ip_srv, 24, ip_srv);
    cfg_srv.tcp.ecn_mode = EcnMode::Rfc3168;
    cfg_srv.tcp.delayed_ack_ns = 40_000_000;
    cfg_srv.static_neighbors.push((ip_peer, mac_peer));
    let mut srv = NetStack::new(dev_srv, cfg_srv).unwrap();
    let listener = srv.listen_tcp(Some(8130)).unwrap();

    let send_raw = |dev: &mut SimPacketDevice, seq: u32, ack: u32, flags: u8, payload: &[u8]| {
        let frame = build_tcp_frame(
            Vec::new(),
            TcpFrameParams {
                dst_mac: mac_srv,
                src_mac: mac_peer,
                vlan_id: None,
                src_ip: ip_peer,
                dst_ip: ip_srv,
                src_port: 42130,
                dst_port: 8130,
                seq,
                ack,
                flags,
                window: 65_535,
                ip_id: 1,
                ecn: None,
                dont_fragment: true,
                options: TcpOptions {
                    mss: Some(1460),
                    sack_permitted: false,
                    ..TcpOptions::default()
                },
                tso_segsz: 0,
            },
            payload,
            OffloadCaps::default(),
        );
        dev.tx_burst(&mut vec![frame]);
    };

    // Non-ECN, non-SACK SYN.
    send_raw(&mut dev_peer, 1000, 0, TCP_SYN, &[]);
    srv.poll_once(1_000_000);
    let mut rx = Vec::new();
    assert_eq!(dev_peer.rx_burst(&mut rx, 4), 1);
    let syn_ack = {
        let eth = EtherFrame::parse(&rx[0].data).unwrap();
        let ip = Ipv4Packet::parse(eth.payload, RxFrameMeta::default()).unwrap();
        TcpSegment::parse(ip.src, ip.dst, ip.payload, RxFrameMeta::default()).unwrap()
    };
    //= references/rfc/rfc3168.txt#section-6.1.1
    //= type=test
    //# If a host has received an ECN-setup SYN packet, then it MAY send
    //# an ECN-setup SYN-ACK packet.  Otherwise, it MUST NOT send an
    //# ECN-setup SYN-ACK packet.
    assert_eq!(syn_ack.flags & (TCP_ECE | TCP_CWR), 0);
    assert!(!syn_ack.options.sack_permitted);

    let srv_ack = syn_ack.seq.wrapping_add(1);
    send_raw(&mut dev_peer, 1001, srv_ack, TCP_ACK, &[]);
    srv.poll_once(2_000_000);
    let _accepted = poll_accept(&listener).unwrap().expect("accepted");

    // Send out-of-order segment (gap at 1001..2001): server must reply immediately with ACK=1001
    // and zero SACK blocks.
    send_raw(&mut dev_peer, 2001, srv_ack, TCP_ACK, &[0x55; 1000]);
    srv.poll_once(3_000_000);
    rx.clear();
    assert_eq!(dev_peer.rx_burst(&mut rx, 4), 1);
    let eth = EtherFrame::parse(&rx[0].data).unwrap();
    let ip = Ipv4Packet::parse(eth.payload, RxFrameMeta::default()).unwrap();
    let dup_ack = TcpSegment::parse(ip.src, ip.dst, ip.payload, RxFrameMeta::default()).unwrap();
    //= references/rfc/rfc5681.txt#section-3.2
    //= type=test
    //# A TCP receiver SHOULD send an immediate duplicate ACK when an out-
    //# of-order segment arrives.
    assert_eq!(dup_ack.ack, 1001);
    //= references/rfc/rfc2018.txt#section-4
    //= type=test
    //# If the data receiver has not received a
    //# SACK-Permitted option for a given connection, it MUST NOT send SACK
    //# options on that connection.
    assert!(dup_ack.options.sack_slice().is_empty());
}

#[test]
fn tcp_ecn_retransmit_and_rto_in_recovery_honor_rfc3168_and_rfc6675() {
    let net = SimNetwork::new(LinkProfile::default());
    let mac_c = MacAddr::new([0x02, 0, 0, 0, 0, 61]);
    let mac_p = MacAddr::new([0x02, 0, 0, 0, 0, 62]);
    let ip_c = Ipv4Addr::new(10, 49, 0, 1);
    let ip_p = Ipv4Addr::new(10, 49, 0, 2);

    let dev_c = net.attach_port(mac_c, Arc::new(AtomicWaker::new()));
    let mut dev_p = net.attach_port(mac_p, Arc::new(AtomicWaker::new()));
    let mut cfg_c = NetConfig::new(ip_c, 24, ip_c);
    cfg_c.tcp.ecn_mode = EcnMode::Rfc3168;
    cfg_c.tcp.min_rto_ns = 500_000_000;
    cfg_c.static_neighbors.push((ip_p, mac_p));
    let mut client = NetStack::new(dev_c, cfg_c).unwrap();

    let mut connect_fut = client
        .connect_tcp(SocketAddrV4::new(ip_p, 8131), Some(42131))
        .unwrap();
    client.poll_once(1_000_000);
    let mut rx = Vec::new();
    assert_eq!(dev_p.rx_burst(&mut rx, 4), 1);
    let syn = {
        let eth = EtherFrame::parse(&rx[0].data).unwrap();
        let ip = Ipv4Packet::parse(eth.payload, RxFrameMeta::default()).unwrap();
        TcpSegment::parse(ip.src, ip.dst, ip.payload, RxFrameMeta::default()).unwrap()
    };
    let send_peer = |dev: &mut SimPacketDevice, seq: u32, ack: u32, flags: u8| {
        let frame = build_tcp_frame(
            Vec::new(),
            TcpFrameParams {
                dst_mac: mac_c,
                src_mac: mac_p,
                vlan_id: None,
                src_ip: ip_p,
                dst_ip: ip_c,
                src_port: 8131,
                dst_port: 42131,
                seq,
                ack,
                flags,
                window: 65_535,
                ip_id: 1,
                ecn: None,
                dont_fragment: true,
                options: TcpOptions {
                    mss: Some(1460),
                    ..TcpOptions::default()
                },
                tso_segsz: 0,
            },
            &[],
            OffloadCaps::default(),
        );
        dev.tx_burst(&mut vec![frame]);
    };
    send_peer(
        &mut dev_p,
        8000,
        syn.seq.wrapping_add(1),
        TCP_SYN | TCP_ACK | TCP_ECE,
    );
    client.poll_once(2_000_000);
    let mut c_stream = poll_connect(&mut connect_fut).unwrap().expect("connected");
    rx.clear();
    let _ = dev_p.rx_burst(&mut rx, 4);

    // Send 1 MSS with ECT(0), verify initial segment has ECT(0).
    let data = vec![0x3cu8; 1448];
    assert_eq!(
        poll_stream_write(&mut c_stream, &data).unwrap(),
        Some(data.len())
    );
    client.poll_once(3_000_000);
    rx.clear();
    assert_eq!(dev_p.rx_burst(&mut rx, 4), 1);
    let orig_ip = Ipv4Packet::parse(
        EtherFrame::parse(&rx[0].data).unwrap().payload,
        RxFrameMeta::default(),
    )
    .unwrap();
    assert_eq!(orig_ip.ecn, Some(EcnCodepoint::Ect0));

    // Trigger TLP probe first (RFC 8985 §7.3): probe retransmit must carry Not-ECT and RTO
    // must remain armed afterwards.
    client.poll_once(250_000_000);
    rx.clear();
    assert_eq!(dev_p.rx_burst(&mut rx, 4), 1);
    let tlp_ip = Ipv4Packet::parse(
        EtherFrame::parse(&rx[0].data).unwrap().payload,
        RxFrameMeta::default(),
    )
    .unwrap();
    assert_eq!(tlp_ip.ecn, None);
    //= references/rfc/rfc8985.txt#section-7.3
    //= type=test
    //# After attempting to send a loss probe, regardless of whether a loss
    //# probe was sent, the sender MUST re-arm the RTO timer, not the PTO
    //# timer, if the FlightSize is not zero.
    assert!(client.next_tcp_timer_deadline_ns().is_some());

    // Advance past RTO: retransmission MUST carry Not-ECT and no CWR (RFC 3168 §6.1.5)
    // and establish RTO recovery with RecoveryPoint = HighData (RFC 6675 §5.1).
    client.poll_once(1_500_000_000);
    rx.clear();
    assert_eq!(dev_p.rx_burst(&mut rx, 4), 1);
    let eth = EtherFrame::parse(&rx[0].data).unwrap();
    let rto_ip = Ipv4Packet::parse(eth.payload, RxFrameMeta::default()).unwrap();
    let rto_seg = TcpSegment::parse(
        rto_ip.src,
        rto_ip.dst,
        rto_ip.payload,
        RxFrameMeta::default(),
    )
    .unwrap();
    //= references/rfc/rfc3168.txt#section-6.1.5
    //= type=test
    //# This document specifies ECN-capable TCP implementations MUST NOT set
    //# either ECT codepoint (ECT(0) or ECT(1)) in the IP header for
    //# retransmitted data packets
    assert_eq!(rto_ip.ecn, None);
    assert_eq!(rto_seg.flags & TCP_CWR, 0);
    //= references/rfc/rfc6675.txt#section-5.1
    //= type=test
    //# If an RTO occurs during loss recovery as specified in this document,
    //# RecoveryPoint MUST be set to HighData.  Further, the new value of
    //# RecoveryPoint MUST be preserved and the loss recovery algorithm
    //# outlined in this document MUST be terminated.  In addition, a new
    //# recovery phase (as described in Section 5) MUST NOT be initiated
    //# until HighACK is greater than or equal to the new value of
    //# RecoveryPoint.
    assert!(client.next_tcp_timer_deadline_ns().is_some());
    assert_eq!(c_stream.stats().rto_timeouts, 1);

    // Zero-window probe (RFC 3168 §6.1.6): peer advertises window=0 while sender has queued data;
    // the emitted probe MUST carry Not-ECT and CWR=0 even though ECN is enabled and CWR is pending.
    send_peer(&mut dev_p, 8001, rto_seg.seq.wrapping_add(1448), TCP_ACK);
    client.poll_once(1_501_000_000);
    let zwp_frame = build_tcp_frame(
        Vec::new(),
        TcpFrameParams {
            dst_mac: mac_c,
            src_mac: mac_p,
            vlan_id: None,
            src_ip: ip_p,
            dst_ip: ip_c,
            src_port: 8131,
            dst_port: 42131,
            seq: 8001,
            ack: rto_seg.seq.wrapping_add(1448),
            flags: TCP_ACK,
            window: 0,
            ip_id: 2,
            ecn: None,
            dont_fragment: true,
            options: TcpOptions {
                mss: Some(1460),
                ..TcpOptions::default()
            },
            tso_segsz: 0,
        },
        &[],
        OffloadCaps::default(),
    );
    dev_p.tx_burst(&mut vec![zwp_frame]);
    assert_eq!(
        poll_stream_write(&mut c_stream, b"probe-data").unwrap(),
        Some(10)
    );
    client.poll_once(1_502_000_000);
    client.poll_once(1_700_000_000);
    rx.clear();
    assert_eq!(dev_p.rx_burst(&mut rx, 4), 1);
    let eth = EtherFrame::parse(&rx[0].data).unwrap();
    let zwp_ip = Ipv4Packet::parse(eth.payload, RxFrameMeta::default()).unwrap();
    let zwp_seg = TcpSegment::parse(
        zwp_ip.src,
        zwp_ip.dst,
        zwp_ip.payload,
        RxFrameMeta::default(),
    )
    .unwrap();
    //= references/rfc/rfc3168.txt#section-6.1.6
    //= type=test
    //# Therefore, the TCP data sender MUST NOT set either an ECT codepoint
    //# or the CWR bit on window probe packets.
    assert_eq!(zwp_ip.ecn, None);
    assert_eq!(zwp_seg.flags & TCP_CWR, 0);
}

struct RawTcpSpec<'a> {
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    options: TcpOptions,
    payload: &'a [u8],
}

struct RawServerFixture {
    _net: SimNetwork,
    srv: NetStack<SimPacketDevice>,
    dev_peer: SimPacketDevice,
    _listener: DpdkTcpListener,
    stream: DpdkTcpStream,
    macs: (MacAddr, MacAddr),
    addrs: (SocketAddrV4, SocketAddrV4),
    srv_nxt: u32,
    rcv_nxt: u32,
}

fn send_raw_tcp(
    dev: &mut SimPacketDevice,
    macs: (MacAddr, MacAddr),
    addrs: (SocketAddrV4, SocketAddrV4),
    spec: RawTcpSpec<'_>,
) {
    let frame = build_tcp_frame(
        Vec::new(),
        TcpFrameParams {
            dst_mac: macs.0,
            src_mac: macs.1,
            vlan_id: None,
            src_ip: *addrs.0.ip(),
            dst_ip: *addrs.1.ip(),
            src_port: addrs.0.port(),
            dst_port: addrs.1.port(),
            seq: spec.seq,
            ack: spec.ack,
            flags: spec.flags,
            window: spec.window,
            ip_id: 1,
            ecn: None,
            dont_fragment: true,
            options: spec.options,
            tso_segsz: 0,
        },
        spec.payload,
        OffloadCaps::default(),
    );
    dev.tx_burst(&mut vec![frame]);
}

fn drain_tcp_segments(dev: &mut SimPacketDevice) -> Vec<(u32, u32, u8, u16, TcpOptions, Vec<u8>)> {
    let mut pkts = Vec::new();
    dev.rx_burst(&mut pkts, 16);
    pkts.into_iter()
        .filter_map(|pkt| {
            let eth = EtherFrame::parse(&pkt.data).ok()?;
            let ip = Ipv4Packet::parse(eth.payload, RxFrameMeta::default()).ok()?;
            if ip.proto != IP_PROTO_TCP {
                return None;
            }
            let seg = TcpSegment::parse(ip.src, ip.dst, ip.payload, RxFrameMeta::default()).ok()?;
            Some((
                seg.seq,
                seg.ack,
                seg.flags,
                seg.window,
                seg.options,
                seg.payload.to_vec(),
            ))
        })
        .collect()
}

fn establish_raw_server(
    rx_buffer_bytes: usize,
    peer_opts: TcpOptions,
    peer_syn_window: u16,
) -> RawServerFixture {
    let net = SimNetwork::new(LinkProfile::default());
    let mac_srv = MacAddr::new([0x02, 0, 0, 0, 0x05, 0x01]);
    let mac_peer = MacAddr::new([0x02, 0, 0, 0, 0x05, 0x02]);
    let ip_srv = Ipv4Addr::new(10, 55, 0, 1);
    let ip_peer = Ipv4Addr::new(10, 55, 0, 2);
    let dev_srv = net.attach_port(mac_srv, Arc::new(AtomicWaker::new()));
    let mut dev_peer = net.attach_port(mac_peer, Arc::new(AtomicWaker::new()));
    let mut cfg = NetConfig::new(ip_srv, 24, ip_srv);
    cfg.tcp.rx_buffer_bytes = rx_buffer_bytes;
    cfg.static_neighbors.push((ip_peer, mac_peer));
    let mut srv = NetStack::new(dev_srv, cfg).unwrap();
    let listener = srv.listen_tcp(Some(8200)).unwrap();
    let peer_addr = SocketAddrV4::new(ip_peer, 45000);
    let srv_addr = SocketAddrV4::new(ip_srv, 8200);

    send_raw_tcp(
        &mut dev_peer,
        (mac_srv, mac_peer),
        (peer_addr, srv_addr),
        RawTcpSpec {
            seq: 1000,
            ack: 0,
            flags: TCP_SYN,
            window: peer_syn_window,
            options: peer_opts,
            payload: &[],
        },
    );
    srv.poll_once(1_000_000);
    let segs = drain_tcp_segments(&mut dev_peer);
    assert_eq!(segs.len(), 1);
    let srv_isn = segs[0].0;
    assert_eq!(segs[0].1, 1001);
    assert_eq!(segs[0].2, TCP_SYN | TCP_ACK);

    let ack_opts = TcpOptions {
        timestamps: peer_opts
            .timestamps
            .map(|(tv, _)| (tv + 1, segs[0].4.timestamps.unwrap().0)),
        ..TcpOptions::default()
    };
    send_raw_tcp(
        &mut dev_peer,
        (mac_srv, mac_peer),
        (peer_addr, srv_addr),
        RawTcpSpec {
            seq: 1001,
            ack: srv_isn.wrapping_add(1),
            flags: TCP_ACK,
            window: peer_syn_window,
            options: ack_opts,
            payload: &[],
        },
    );
    srv.poll_once(2_000_000);
    let (stream, _) = poll_accept(&listener).unwrap().expect("accepted");
    RawServerFixture {
        _net: net,
        srv,
        dev_peer,
        _listener: listener,
        stream,
        macs: (mac_srv, mac_peer),
        addrs: (peer_addr, srv_addr),
        srv_nxt: srv_isn.wrapping_add(1),
        rcv_nxt: 1001,
    }
}

//= references/rfc/rfc5961.txt#section-3.2
//= type=test
//# 1) If the RST bit is set and the sequence number is outside the
//#    current receive window, silently drop the segment.
//
//= references/rfc/rfc5961.txt#section-3.2
//= type=test
//# 2) If the RST bit is set and the sequence number exactly matches the
//#    next expected sequence number (RCV.NXT), then TCP MUST reset the
//#    connection.
//
//= references/rfc/rfc5961.txt#section-3.2
//= type=test
//# 3) If the RST bit is set and the sequence number does not exactly
//#    match the next expected sequence value, yet is within the current
//#    receive window (RCV.NXT < SEG.SEQ < RCV.NXT+RCV.WND), TCP MUST
//#    send an acknowledgment (challenge ACK):
//#
//#    <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>
//
//= references/rfc/rfc5961.txt#section-4.2
//= type=test
//# 1) If the SYN bit is set, irrespective of the sequence number, TCP
//#    MUST send an ACK (also referred to as challenge ACK) to the remote
//#    peer:
//#
//#    <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>
//#
//#    After sending the acknowledgment, TCP MUST drop the unacceptable
//#    segment and stop processing further.
#[test]
fn tcp_rfc5961_challenge_ack_for_rst_and_syn() {
    let RawServerFixture {
        _net,
        mut srv,
        mut dev_peer,
        _listener,
        mut stream,
        macs,
        addrs,
        srv_nxt,
        rcv_nxt,
    } = establish_raw_server(
        64 * 1024,
        TcpOptions {
            mss: Some(1460),
            sack_permitted: true,
            ..TcpOptions::default()
        },
        32_768,
    );
    let tuple = TcpTuple {
        local_port: addrs.1.port(),
        remote: addrs.0,
    };

    // 1. Out-of-window RST is silently dropped.
    send_raw_tcp(
        &mut dev_peer,
        macs,
        addrs,
        RawTcpSpec {
            seq: rcv_nxt.wrapping_add(1_000_000),
            ack: srv_nxt,
            flags: TCP_RST | TCP_ACK,
            window: 0,
            options: TcpOptions::default(),
            payload: &[],
        },
    );
    srv.poll_once(3_000_000);
    assert!(drain_tcp_segments(&mut dev_peer).is_empty());
    assert_eq!(srv.tcp_state(tuple), Some(TcpState::Established));

    // 2. In-window non-exact RST elicits a challenge ACK and leaves connection Established.
    send_raw_tcp(
        &mut dev_peer,
        macs,
        addrs,
        RawTcpSpec {
            seq: rcv_nxt.wrapping_add(100),
            ack: srv_nxt,
            flags: TCP_RST | TCP_ACK,
            window: 0,
            options: TcpOptions::default(),
            payload: &[],
        },
    );
    srv.poll_once(4_000_000);
    let acks = drain_tcp_segments(&mut dev_peer);
    assert_eq!(acks.len(), 1);
    assert_eq!(
        (acks[0].0, acks[0].1, acks[0].2),
        (srv_nxt, rcv_nxt, TCP_ACK)
    );
    assert_eq!(srv.tcp_state(tuple), Some(TcpState::Established));

    // 3. In-window SYN elicits a challenge ACK without resetting.
    send_raw_tcp(
        &mut dev_peer,
        macs,
        addrs,
        RawTcpSpec {
            seq: rcv_nxt.wrapping_add(10),
            ack: srv_nxt,
            flags: TCP_SYN,
            window: 0,
            options: TcpOptions::default(),
            payload: &[],
        },
    );
    srv.poll_once(5_000_000);
    let acks = drain_tcp_segments(&mut dev_peer);
    assert_eq!(acks.len(), 1);
    assert_eq!(
        (acks[0].0, acks[0].1, acks[0].2),
        (srv_nxt, rcv_nxt, TCP_ACK)
    );
    assert_eq!(srv.tcp_state(tuple), Some(TcpState::Established));

    // 4. Out-of-window SYN carrying payload elicits a challenge ACK with NO bogus D-SACK block.
    send_raw_tcp(
        &mut dev_peer,
        macs,
        addrs,
        RawTcpSpec {
            seq: rcv_nxt.wrapping_sub(50),
            ack: srv_nxt,
            flags: TCP_SYN,
            window: 0,
            options: TcpOptions::default(),
            payload: b"junk-syn-payload",
        },
    );
    srv.poll_once(6_000_000);
    let acks = drain_tcp_segments(&mut dev_peer);
    assert_eq!(acks.len(), 1);
    assert_eq!(
        (acks[0].0, acks[0].1, acks[0].2),
        (srv_nxt, rcv_nxt, TCP_ACK)
    );
    assert_eq!(acks[0].4.sack_block_count, 0);
    assert_eq!(srv.tcp_state(tuple), Some(TcpState::Established));

    // 5. Exact RCV.NXT RST closes the connection with ConnectionReset.
    send_raw_tcp(
        &mut dev_peer,
        macs,
        addrs,
        RawTcpSpec {
            seq: rcv_nxt,
            ack: srv_nxt,
            flags: TCP_RST,
            window: 0,
            options: TcpOptions::default(),
            payload: &[],
        },
    );
    srv.poll_once(7_000_000);
    assert_eq!(srv.tcp_state(tuple), None);
    let mut scratch = Vec::new();
    assert_eq!(
        poll_stream_read(&mut stream, &mut scratch)
            .unwrap_err()
            .kind(),
        io::ErrorKind::ConnectionReset
    );
}

//= references/rfc/rfc7323.txt#section-2.2
//= type=test
//# This option is an offer, not a promise; both sides MUST send Window
//# Scale options in their <SYN> segments to enable window scaling in
//# either direction.
//
//= references/rfc/rfc7323.txt#section-2.2
//= type=test
//# The window field in a segment where the SYN bit is set (i.e., a <SYN>
//# or <SYN,ACK>) MUST NOT be scaled.
//
//= references/rfc/rfc7323.txt#section-2.3
//= type=test
//# The window field (SEG.WND) in the header of every incoming
//# segment, with the exception of <SYN> segments, MUST be left-
//# shifted by Snd.Wind.Shift bits before updating SND.WND:
//
//= references/rfc/rfc7323.txt#section-2.3
//= type=test
//# The window field (SEG.WND) of every outgoing segment, with the
//# exception of <SYN> segments, MUST be right-shifted by
//# Rcv.Wind.Shift bits:
//
//= references/rfc/rfc7323.txt#section-2.3
//= type=test
//# If a Window Scale option is received with a shift.cnt value larger than
//# 14, the TCP SHOULD log the error but MUST use 14 instead of the
//# specified value.
//
//= references/rfc/rfc7323.txt#section-2.4
//= type=test
//# 4)  On first retransmission, or if the sequence number is out of
//#     window by less than 2^Rcv.Wind.Shift, then do normal
//#     retransmission(s) without regard to the receiver window as long
//#     as the original segment was in window when it was sent.
//
//= references/rfc/rfc7323.txt#section-3.2
//= type=test
//# If the ACK bit is not set in the outgoing TCP header, the sender of that
//# segment SHOULD set the TSecr field to zero.
//
//= references/rfc/rfc7323.txt#section-3.2
//= type=test
//# If a non-<RST> segment is received without a TSopt, a TCP SHOULD silently
//# drop the segment.  A TCP MUST NOT abort a TCP connection because any
//# segment lacks an expected TSopt.
//
//= references/rfc/rfc7323.txt#section-4.3
//= type=test
//# (2)  If:
//#
//#          SEG.TSval >= TS.Recent and SEG.SEQ <= Last.ACK.sent
//#
//#      then SEG.TSval is copied to TS.Recent; otherwise, it is ignored.
//
//= references/rfc/rfc7323.txt#section-5.2
//= type=test
//# When an <RST> segment is
//# received, it MUST NOT be subjected to the PAWS check by verifying an
//# acceptable value in SEG.TSval, and information from the Timestamps
//# option MUST NOT be used to update connection state information.
//
//= references/rfc/rfc7323.txt#section-5.3
//= type=test
//# R1)  If there is a Timestamps option in the arriving segment,
//#      SEG.TSval < TS.Recent, TS.Recent is valid (see later
//#      discussion), and if the RST bit is not set, then treat the
//#      arriving segment as not acceptable:
//#
//#         Send an acknowledgment in reply as specified in Section 3.9
//#         of [RFC0793], page 69, and drop the segment.
#[test]
fn tcp_rfc7323_window_scale_timestamps_and_paws() {
    // 1. WSopt shift count > 14 MUST be clamped to 14 on parse.
    let raw_ws_frame = build_tcp_frame(
        Vec::new(),
        TcpFrameParams {
            dst_mac: MacAddr::new([0x02, 0, 0, 0, 0, 1]),
            src_mac: MacAddr::new([0x02, 0, 0, 0, 0, 2]),
            vlan_id: None,
            src_ip: Ipv4Addr::new(10, 56, 0, 2),
            dst_ip: Ipv4Addr::new(10, 56, 0, 1),
            src_port: 40000,
            dst_port: 80,
            seq: 1,
            ack: 0,
            flags: TCP_SYN,
            window: 1024,
            ip_id: 1,
            ecn: None,
            dont_fragment: true,
            options: TcpOptions::default(),
            tso_segsz: 0,
        },
        &[],
        OffloadCaps::default(),
    );
    let mut forged = raw_ws_frame.data;
    // Inject raw WSopt [kind=3, len=3, shift=20, NOP=1] into a 24B TCP header.
    let ip_off = 14;
    let tcp_off = ip_off + 20;
    forged[ip_off + 2..ip_off + 4].copy_from_slice(&44u16.to_be_bytes());
    forged[ip_off + 10..ip_off + 12].fill(0);
    let ip_ck = ipv4_header_checksum(&forged[ip_off..tcp_off]);
    forged[ip_off + 10..ip_off + 12].copy_from_slice(&ip_ck.to_be_bytes());
    forged[tcp_off + 12] = 6 << 4; // 24B header
    forged[tcp_off + 16..tcp_off + 18].fill(0);
    forged.extend_from_slice(&[3, 3, 20, 1]);
    let tcp_ck = crate::checksum::ipv4_tcp_checksum(
        Ipv4Addr::new(10, 56, 0, 2),
        Ipv4Addr::new(10, 56, 0, 1),
        &forged[tcp_off..],
        &[],
    );
    forged[tcp_off + 16..tcp_off + 18].copy_from_slice(&tcp_ck.to_be_bytes());
    let eth = EtherFrame::parse(&forged).unwrap();
    let ip = Ipv4Packet::parse(eth.payload, RxFrameMeta::default()).unwrap();
    let parsed = TcpSegment::parse(ip.src, ip.dst, ip.payload, RxFrameMeta::default()).unwrap();
    assert_eq!(parsed.options.window_scale, Some(14));

    // 2. Establish with WSopt=4 and TSopt (TSval=1000) and a 256 KiB RX buffer (rcv_wscale=3).
    let RawServerFixture {
        _net,
        mut srv,
        mut dev_peer,
        _listener,
        mut stream,
        macs,
        addrs,
        srv_nxt,
        rcv_nxt,
    } = establish_raw_server(
        256 * 1024,
        TcpOptions {
            mss: Some(1460),
            window_scale: Some(4),
            timestamps: Some((1000, 0)),
            ..TcpOptions::default()
        },
        1024,
    );
    let tuple = TcpTuple {
        local_port: addrs.1.port(),
        remote: addrs.0,
    };

    // 3. Non-RST segment missing negotiated TSopt is silently dropped without aborting.
    send_raw_tcp(
        &mut dev_peer,
        macs,
        addrs,
        RawTcpSpec {
            seq: rcv_nxt,
            ack: srv_nxt,
            flags: TCP_ACK,
            window: 64,
            options: TcpOptions::default(),
            payload: b"no-tsopt",
        },
    );
    srv.poll_once(3_000_000);
    assert!(drain_tcp_segments(&mut dev_peer).is_empty());
    assert_eq!(srv.tcp_state(tuple), Some(TcpState::Established));

    // 4. Stale TSval (< TS.Recent = 1001) triggers PAWS ACK and drops payload.
    send_raw_tcp(
        &mut dev_peer,
        macs,
        addrs,
        RawTcpSpec {
            seq: rcv_nxt,
            ack: srv_nxt,
            flags: TCP_ACK,
            window: 64,
            options: TcpOptions {
                timestamps: Some((999, 0)),
                ..TcpOptions::default()
            },
            payload: b"stale-ts",
        },
    );
    srv.poll_once(4_000_000);
    let acks = drain_tcp_segments(&mut dev_peer);
    assert_eq!(acks.len(), 1);
    assert_eq!(acks[0].1, rcv_nxt);
    assert_eq!(acks[0].4.timestamps.unwrap().1, 1001);
    // Outgoing window on 256 KiB ring has rcv_wscale=3 (262_144 >> 2 == 65_536 > u16::MAX),
    // so the wire field is right-shifted by 3 bits (32_768 << 3 == 262_144).
    assert_eq!(acks[0].3, 32_768);
    assert_eq!(u32::from(acks[0].3) << 3, 256 * 1024);

    // 5. Outbound SYN from active connect carries TSecr == 0 when ACK bit is off.
    let net2 = SimNetwork::new(LinkProfile::default());
    let mac_c = MacAddr::new([0x02, 0, 0, 0, 0x06, 0x01]);
    let mac_s = MacAddr::new([0x02, 0, 0, 0, 0x06, 0x02]);
    let ip_c = Ipv4Addr::new(10, 57, 0, 1);
    let ip_s = Ipv4Addr::new(10, 57, 0, 2);
    let dev_c = net2.attach_port(mac_c, Arc::new(AtomicWaker::new()));
    let mut dev_s = net2.attach_port(mac_s, Arc::new(AtomicWaker::new()));
    let mut cfg_c = NetConfig::new(ip_c, 24, ip_c);
    cfg_c.static_neighbors.push((ip_s, mac_s));
    let mut client = NetStack::new(dev_c, cfg_c).unwrap();
    let _fut = client
        .connect_tcp(SocketAddrV4::new(ip_s, 8201), Some(46000))
        .unwrap();
    client.poll_once(1_000_000);
    let syns = drain_tcp_segments(&mut dev_s);
    assert_eq!(syns.len(), 1);
    assert_eq!(syns[0].4.timestamps.unwrap().1, 0);

    // 6. RST with stale TSval bypasses PAWS and resets the server connection.
    send_raw_tcp(
        &mut dev_peer,
        macs,
        addrs,
        RawTcpSpec {
            seq: rcv_nxt,
            ack: srv_nxt,
            flags: TCP_RST,
            window: 0,
            options: TcpOptions {
                timestamps: Some((1, 0)),
                ..TcpOptions::default()
            },
            payload: &[],
        },
    );
    srv.poll_once(5_000_000);
    assert_eq!(srv.tcp_state(tuple), None);
    let mut scratch = Vec::new();
    assert_eq!(
        poll_stream_read(&mut stream, &mut scratch)
            .unwrap_err()
            .kind(),
        io::ErrorKind::ConnectionReset
    );
}

//= references/rfc/rfc6691.txt#section-2
//= type=test
//# When calculating the value to put in the TCP MSS option, the MTU
//# value SHOULD be decreased by only the size of the fixed IP and TCP
//# headers and SHOULD NOT be decreased to account for any possible IP or
//# TCP options; conversely, the sender MUST reduce the TCP data length
//# to account for any IP or TCP options that it is including in the
//# packets that it sends.
//
//= references/rfc/rfc6691.txt#section-2
//= type=test
//# The size of the fixed TCP header is 20 bytes [RFC793], the size of
//# the fixed IPv4 header is 20 bytes [RFC791], and the size of the fixed
//# IPv6 header is 40 bytes [RFC2460].
#[test]
fn tcp_rfc6691_mss_option_and_option_adjusted_payload_length() {
    let net = SimNetwork::new(LinkProfile::default());
    let mac_c = MacAddr::new([0x02, 0, 0, 0, 0x07, 0x01]);
    let mac_s = MacAddr::new([0x02, 0, 0, 0, 0x07, 0x02]);
    let ip_c = Ipv4Addr::new(10, 58, 0, 1);
    let ip_s = Ipv4Addr::new(10, 58, 0, 2);
    let dev_c = net.attach_port(mac_c, Arc::new(AtomicWaker::new()));
    let mut dev_s = net.attach_port(mac_s, Arc::new(AtomicWaker::new()));
    let mut cfg_c = NetConfig::new(ip_c, 24, ip_c);
    cfg_c.static_neighbors.push((ip_s, mac_s));
    let mut client = NetStack::new(dev_c, cfg_c).unwrap();
    let mut fut = client
        .connect_tcp(SocketAddrV4::new(ip_s, 8202), Some(47000))
        .unwrap();
    client.poll_once(1_000_000);
    let syns = drain_tcp_segments(&mut dev_s);
    // MTU 1500 - 20B IPv4 - 20B TCP = 1460 (not reduced by TSopt).
    assert_eq!(syns[0].4.mss, Some(1460));

    // Complete handshake with TSopt enabled.
    let ts = syns[0].4.timestamps.unwrap().0;
    send_raw_tcp(
        &mut dev_s,
        (mac_c, mac_s),
        (
            SocketAddrV4::new(ip_s, 8202),
            SocketAddrV4::new(ip_c, 47000),
        ),
        RawTcpSpec {
            seq: 5000,
            ack: syns[0].0.wrapping_add(1),
            flags: TCP_SYN | TCP_ACK,
            window: 65_535,
            options: TcpOptions {
                mss: Some(1460),
                timestamps: Some((777, ts)),
                ..TcpOptions::default()
            },
            payload: &[],
        },
    );
    client.poll_once(2_000_000);
    let mut stream = poll_connect(&mut fut).unwrap().expect("connected");
    let _ = drain_tcp_segments(&mut dev_s);

    // Send 4000B -> data payload MUST be trimmed by 12B TSopt (1460 - 12 = 1448B).
    assert_eq!(
        poll_stream_write(&mut stream, &[0x44u8; 4000]).unwrap(),
        Some(4000)
    );
    client.poll_once(3_000_000);
    let data_segs = drain_tcp_segments(&mut dev_s);
    assert!(data_segs.len() >= 2);
    assert_eq!(data_segs[0].5.len(), 1448);
    assert!(data_segs[0].4.timestamps.is_some());
}

//= references/rfc/rfc9293.txt#section-3.8.4
//= type=test
//# An implementation SHOULD send a keep-alive segment with no data
//# (SHLD-12); however, it MAY be configurable to send a keep-alive
//# segment containing one garbage octet (MAY-6), for compatibility with
//# erroneous TCP implementations.
//
//= references/rfc/rfc9293.txt#section-3.6.1
//= type=test
//# If such a host issues a CLOSE call while
//# received data is still pending in the TCP connection, or if new data
//# is received after CLOSE is called, its TCP implementation SHOULD send
//# a RST to show that data was lost (SHLD-3).
//= references/rfc/rfc1122.txt
//= type=test
//# If such a host issues a
//# CLOSE call while received data is still pending in TCP, or
//# if new data is received after CLOSE is called, its TCP
//# SHOULD send a RST to show that data was lost.
//= references/rfc/rfc1122.txt
//= type=test
//# An implementation SHOULD send a keep-alive segment with no
//# data;
#[test]
fn tcp_keepalive_sends_empty_probe_and_unread_drop_sends_rst() {
    let RawServerFixture {
        _net,
        mut srv,
        mut dev_peer,
        _listener,
        stream,
        macs,
        addrs,
        srv_nxt,
        rcv_nxt,
    } = establish_raw_server(
        64 * 1024,
        TcpOptions {
            mss: Some(1460),
            ..TcpOptions::default()
        },
        32_768,
    );
    stream
        .set_keepalive(
            Duration::from_millis(100),
            Some(Duration::from_millis(50)),
            Some(1),
        )
        .unwrap();
    srv.poll_once(3_000_000);

    // Advance past keepalive idle time -> emits 0-byte probe at SND.UNA - 1.
    srv.poll_once(103_000_000);
    let probes = drain_tcp_segments(&mut dev_peer);
    assert_eq!(probes.len(), 1);
    assert_eq!(probes[0].0, srv_nxt.wrapping_sub(1));
    assert_eq!(probes[0].1, rcv_nxt);
    assert_eq!(probes[0].2, TCP_ACK);
    assert!(probes[0].5.is_empty());

    // Deliver unread data, then drop stream -> MUST emit RST (RFC 9293 §3.6.1 SHLD-3).
    send_raw_tcp(
        &mut dev_peer,
        macs,
        addrs,
        RawTcpSpec {
            seq: rcv_nxt,
            ack: srv_nxt,
            flags: TCP_ACK,
            window: 32_768,
            options: TcpOptions::default(),
            payload: b"unread-data",
        },
    );
    srv.poll_once(104_000_000);
    drop(stream);
    srv.poll_once(105_000_000);
    let out = drain_tcp_segments(&mut dev_peer);
    assert!(out.iter().any(|seg| (seg.2 & TCP_RST) != 0));
}

//= references/rfc/rfc9293.txt#section-3.10.7.1
//= type=test
//# An incoming
//# segment containing a RST is discarded.  An incoming segment not
//# containing a RST causes a RST to be sent in response.
//
//= references/rfc/rfc9293.txt#section-3.10.7.1
//= type=test
//# If the ACK bit is off, sequence number zero is used,
//#
//#    <SEQ=0><ACK=SEG.SEQ+SEG.LEN><CTL=RST,ACK>
//#
//# If the ACK bit is on,
//#
//#    <SEQ=SEG.ACK><CTL=RST>
//
//= references/rfc/rfc9293.txt#section-3.10.7.2
//= type=test
//# An incoming RST should be ignored.  Return.
//
//= references/rfc/rfc9293.txt#section-3.10.7.2
//= type=test
//# An acceptable reset segment should be
//# formed for any arriving ACK-bearing segment.  The RST should be
//# formatted as follows:
//#
//#    <SEQ=SEG.ACK><CTL=RST>
//
//= references/rfc/rfc9293.txt#section-3.10.7.3
//= type=test
//# If SEG.ACK =< ISS or SEG.ACK > SND.NXT, send a reset (unless
//# the RST bit is set, if so drop the segment and return)
//#
//#    <SEQ=SEG.ACK><CTL=RST>
//
//= references/rfc/rfc9293.txt#section-3.10.7.4
//= type=test
//# If SND.UNA =< SEG.ACK =< SND.NXT, the send window should
//# be updated.  If (SND.WL1 < SEG.SEQ or (SND.WL1 = SEG.SEQ
//# and SND.WL2 =< SEG.ACK)), set SND.WND <- SEG.WND, set
//# SND.WL1 <- SEG.SEQ, and set SND.WL2 <- SEG.ACK.
#[test]
fn tcp_closed_listen_syn_sent_rst_and_window_update_rules() {
    let net = SimNetwork::new(LinkProfile::default());
    let mac_srv = MacAddr::new([0x02, 0, 0, 0, 0x08, 0x01]);
    let mac_peer = MacAddr::new([0x02, 0, 0, 0, 0x08, 0x02]);
    let ip_srv = Ipv4Addr::new(10, 59, 0, 1);
    let ip_peer = Ipv4Addr::new(10, 59, 0, 2);
    let dev_srv = net.attach_port(mac_srv, Arc::new(AtomicWaker::new()));
    let mut dev_peer = net.attach_port(mac_peer, Arc::new(AtomicWaker::new()));
    let mut cfg = NetConfig::new(ip_srv, 24, ip_srv);
    cfg.static_neighbors.push((ip_peer, mac_peer));
    let mut srv = NetStack::new(dev_srv, cfg).unwrap();
    let _listener = srv.listen_tcp(Some(8300)).unwrap();
    let peer = SocketAddrV4::new(ip_peer, 48000);
    let closed = SocketAddrV4::new(ip_srv, 8399);
    let listen = SocketAddrV4::new(ip_srv, 8300);

    // 1. CLOSED: RST ignored; SYN -> RST|ACK(0, seq+1); ACK -> RST(ack).
    send_raw_tcp(
        &mut dev_peer,
        (mac_srv, mac_peer),
        (peer, closed),
        RawTcpSpec {
            seq: 10,
            ack: 0,
            flags: TCP_RST,
            window: 0,
            options: TcpOptions::default(),
            payload: &[],
        },
    );
    srv.poll_once(1_000_000);
    assert!(drain_tcp_segments(&mut dev_peer).is_empty());

    send_raw_tcp(
        &mut dev_peer,
        (mac_srv, mac_peer),
        (peer, closed),
        RawTcpSpec {
            seq: 100,
            ack: 0,
            flags: TCP_SYN,
            window: 0,
            options: TcpOptions::default(),
            payload: &[],
        },
    );
    srv.poll_once(2_000_000);
    let out = drain_tcp_segments(&mut dev_peer);
    assert_eq!((out[0].0, out[0].1, out[0].2), (0, 101, TCP_RST | TCP_ACK));

    send_raw_tcp(
        &mut dev_peer,
        (mac_srv, mac_peer),
        (peer, closed),
        RawTcpSpec {
            seq: 100,
            ack: 555,
            flags: TCP_ACK,
            window: 0,
            options: TcpOptions::default(),
            payload: &[],
        },
    );
    srv.poll_once(3_000_000);
    let out = drain_tcp_segments(&mut dev_peer);
    assert_eq!((out[0].0, out[0].1, out[0].2), (555, 0, TCP_RST));

    // 2. LISTEN: RST ignored; ACK -> RST(ack).
    send_raw_tcp(
        &mut dev_peer,
        (mac_srv, mac_peer),
        (peer, listen),
        RawTcpSpec {
            seq: 10,
            ack: 0,
            flags: TCP_RST,
            window: 0,
            options: TcpOptions::default(),
            payload: &[],
        },
    );
    srv.poll_once(4_000_000);
    assert!(drain_tcp_segments(&mut dev_peer).is_empty());

    send_raw_tcp(
        &mut dev_peer,
        (mac_srv, mac_peer),
        (peer, listen),
        RawTcpSpec {
            seq: 10,
            ack: 777,
            flags: TCP_ACK,
            window: 0,
            options: TcpOptions::default(),
            payload: &[],
        },
    );
    srv.poll_once(5_000_000);
    let out = drain_tcp_segments(&mut dev_peer);
    assert_eq!((out[0].0, out[0].1, out[0].2), (777, 0, TCP_RST));

    // 3. SYN-SENT: invalid ACK elicits RST(seg.ack) without closing.
    let mut fut = srv
        .connect_tcp(SocketAddrV4::new(ip_peer, 9001), Some(48100))
        .unwrap();
    srv.poll_once(6_000_000);
    let syns = drain_tcp_segments(&mut dev_peer);
    let bad_ack = syns[0].0.wrapping_add(99);
    send_raw_tcp(
        &mut dev_peer,
        (mac_srv, mac_peer),
        (
            SocketAddrV4::new(ip_peer, 9001),
            SocketAddrV4::new(ip_srv, 48100),
        ),
        RawTcpSpec {
            seq: 500,
            ack: bad_ack,
            flags: TCP_SYN | TCP_ACK,
            window: 1024,
            options: TcpOptions::default(),
            payload: &[],
        },
    );
    srv.poll_once(7_000_000);
    let out = drain_tcp_segments(&mut dev_peer);
    assert_eq!((out[0].0, out[0].2), (bad_ack, TCP_RST));
    assert!(poll_connect(&mut fut).unwrap().is_none());

    // 4. ESTABLISHED: stale SND.WL1/SND.WL2 segment must not shrink SND.WND to zero.
    send_raw_tcp(
        &mut dev_peer,
        (mac_srv, mac_peer),
        (
            SocketAddrV4::new(ip_peer, 9001),
            SocketAddrV4::new(ip_srv, 48100),
        ),
        RawTcpSpec {
            seq: 500,
            ack: syns[0].0.wrapping_add(1),
            flags: TCP_SYN | TCP_ACK,
            window: 1460,
            options: TcpOptions {
                mss: Some(1460),
                ..TcpOptions::default()
            },
            payload: &[],
        },
    );
    srv.poll_once(8_000_000);
    let mut stream = poll_connect(&mut fut).unwrap().expect("connected");
    let _ = drain_tcp_segments(&mut dev_peer);
    // Send an acceptable OOO empty ACK at seq=502 to advance SND.WL1 = 502 while keeping
    // RCV.NXT = 501, then send an acceptable seq=501 (< SND.WL1) ACK with window=0:
    // the SND.WL1 check must ignore the stale window update and keep SND.WND = 4096.
    send_raw_tcp(
        &mut dev_peer,
        (mac_srv, mac_peer),
        (
            SocketAddrV4::new(ip_peer, 9001),
            SocketAddrV4::new(ip_srv, 48100),
        ),
        RawTcpSpec {
            seq: 502,
            ack: syns[0].0.wrapping_add(1),
            flags: TCP_ACK,
            window: 4096,
            options: TcpOptions::default(),
            payload: &[],
        },
    );
    srv.poll_once(9_000_000);
    send_raw_tcp(
        &mut dev_peer,
        (mac_srv, mac_peer),
        (
            SocketAddrV4::new(ip_peer, 9001),
            SocketAddrV4::new(ip_srv, 48100),
        ),
        RawTcpSpec {
            seq: 501,
            ack: syns[0].0.wrapping_add(1),
            flags: TCP_ACK,
            window: 0,
            options: TcpOptions::default(),
            payload: &[],
        },
    );
    srv.poll_once(10_000_000);
    let _ = drain_tcp_segments(&mut dev_peer);
    assert_eq!(
        poll_stream_write(&mut stream, &[0x99u8; 512]).unwrap(),
        Some(512)
    );
    srv.poll_once(11_000_000);
    assert_eq!(drain_tcp_segments(&mut dev_peer).len(), 1);
}

#[test]
fn tcp_omitted_mss_defaults_to_536_and_time_wait_reincarnation_advances_iss() {
    //= references/rfc/rfc1122.txt
    //= type=test
    //# If an MSS option is not received at connection setup, TCP
    //# MUST assume a default send MSS of 536 (576-40) [TCP:4].
    //= references/rfc/rfc1122.txt
    //= type=test
    //# assigns its initial sequence number for the new
    //# connection to be larger than the largest sequence
    //# number it used on the previous connection incarnation,
    //= references/rfc/rfc1122.txt
    //= type=test
    //# A TCP SHOULD implement a delayed ACK, but an ACK should not
    //# be excessively delayed; in particular, the delay MUST be
    //# less than 0.5 seconds, and in a stream of full-sized
    //# segments there SHOULD be an ACK for at least every second
    //# segment.
    let default_cfg = TcpConfig::default();
    assert!(default_cfg.delayed_ack_ns < 500_000_000);

    let RawServerFixture {
        _net,
        mut srv,
        mut dev_peer,
        _listener,
        stream,
        macs,
        addrs,
        srv_nxt,
        rcv_nxt,
    } = establish_raw_server(64 * 1024, TcpOptions::default(), 32_768);
    let tuple = TcpTuple {
        local_port: addrs.1.port(),
        remote: addrs.0,
    };
    assert_eq!(srv.tcp_mss_and_una(tuple).unwrap().0, 536);

    // Close actively from the server so it enters TIME_WAIT with prior SND.NXT = srv_nxt + 1.
    drop(stream);
    srv.poll_once(3_000_000);
    let fins = drain_tcp_segments(&mut dev_peer);
    assert!(fins.iter().any(|seg| (seg.2 & TCP_FIN) != 0));
    let prior_snd_nxt = srv_nxt.wrapping_add(1);
    send_raw_tcp(
        &mut dev_peer,
        macs,
        addrs,
        RawTcpSpec {
            seq: rcv_nxt,
            ack: prior_snd_nxt,
            flags: TCP_FIN | TCP_ACK,
            window: 32_768,
            options: TcpOptions::default(),
            payload: &[],
        },
    );
    srv.poll_once(4_000_000);
    let _ = drain_tcp_segments(&mut dev_peer);
    assert_eq!(srv.tcp_state(tuple), Some(TcpState::TimeWait));

    // Reincarnate with a fresh pure SYN (seq > RCV.NXT) and verify ISS > prior SND.NXT.
    send_raw_tcp(
        &mut dev_peer,
        macs,
        addrs,
        RawTcpSpec {
            seq: rcv_nxt.wrapping_add(100),
            ack: 0,
            flags: TCP_SYN,
            window: 32_768,
            options: TcpOptions::default(),
            payload: &[],
        },
    );
    srv.poll_once(5_000_000);
    let syn_acks = drain_tcp_segments(&mut dev_peer);
    assert_eq!(syn_acks.len(), 1);
    assert_eq!(syn_acks[0].2, TCP_SYN | TCP_ACK);
    assert!(
        SeqNum(syn_acks[0].0).gt(SeqNum(prior_snd_nxt)),
        "reincarnated ISS {} must exceed prior SND.NXT {}",
        syn_acks[0].0,
        prior_snd_nxt
    );
}
