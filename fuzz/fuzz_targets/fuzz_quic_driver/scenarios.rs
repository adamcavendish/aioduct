use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use aioduct::__fuzz::quic::connection::{QuicAcceptBi, QuicAcceptUni, QuicConnection};
use aioduct::__fuzz::quic::driver_state::{
    Driver, DriverRole, DriverTermination, HandleOwner, SocketOperation, should_record_io,
};
use aioduct::__fuzz::quic::endpoint::QuicEndpoint;
use aioduct::__fuzz::quic::stream::{QuicRecvStream, QuicSendStream, QuicStopped};
use aioduct::__fuzz::quic::udp::{
    MAX_POLL_SEND_RETRIES, ecn_from_proto, ecn_to_proto, poll_send_loop,
};
use aioduct::__fuzz::quic::udp_api::{EcnCodepoint, H3UdpSocket};
use bytes::Bytes;
use quinn_proto::{
    ConnectError, Connection, ConnectionError, ConnectionHandle, Dir, Endpoint, Side, StreamId,
    VarInt, WriteError,
};

use crate::mock_crypto::*;
use crate::virtual_net::*;

// ── Track 0: UDP helpers, ECN, poll_send_loop, and Driver state ─────────────

struct ScriptWait {
    steps: VecDeque<Poll<io::Result<()>>>,
    polls: Arc<AtomicUsize>,
}

impl Future for ScriptWait {
    type Output = io::Result<()>;

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.polls.fetch_add(1, Ordering::Relaxed);
        self.steps.pop_front().unwrap_or(Poll::Ready(Ok(())))
    }
}

fn check_udp_and_driver_state(data: &[u8]) -> Result<(), String> {
    let mut cur = Cursor::new(data);

    // 1. ECN bit decoding and quinn-proto bijection.
    for bits in 0u8..=u8::MAX {
        let ecn = EcnCodepoint::from_bits(bits);
        match bits & 0b11 {
            0b00 => {
                if ecn.is_some() {
                    return Err("Not-ECT decoded as Some".to_owned());
                }
            }
            0b01 => {
                if ecn != Some(EcnCodepoint::Ect1) || !EcnCodepoint::Ect1.is_ect() {
                    return Err("ECT(1) mismatch".to_owned());
                }
            }
            0b10 => {
                if ecn != Some(EcnCodepoint::Ect0) || !EcnCodepoint::Ect0.is_ect() {
                    return Err("ECT(0) mismatch".to_owned());
                }
            }
            _ => {
                if ecn != Some(EcnCodepoint::Ce) || !EcnCodepoint::Ce.is_ce() {
                    return Err("CE mismatch".to_owned());
                }
            }
        }
        if ecn_from_proto(ecn_to_proto(ecn)) != ecn {
            return Err("ECN proto roundtrip mismatch".to_owned());
        }
    }

    // 2. poll_send_loop bounds and completed-future cleanup.
    let mut wait: Option<ScriptWait> = None;
    let mut send_calls = 0usize;
    let wait_polls = Arc::new(AtomicUsize::new(0));
    let mut send_script = VecDeque::new();
    for _ in 0..8 {
        let kind = match cur.u8() % 5 {
            0 => Ok(()),
            1 => Err(io::Error::from(io::ErrorKind::WouldBlock)),
            2 => Err(io::Error::from(io::ErrorKind::Interrupted)),
            3 => Err(io::Error::from(io::ErrorKind::BrokenPipe)),
            _ => Err(io::Error::from(io::ErrorKind::WouldBlock)),
        };
        send_script.push_back(kind);
    }
    let wait_kind = cur.u8() % 3;
    let (waker, woken) = flag_waker();
    let mut cx = Context::from_waker(&waker);
    let poll_res = poll_send_loop(
        &mut wait,
        &mut cx,
        || {
            send_calls += 1;
            send_script.pop_front().unwrap_or(Ok(()))
        },
        || {
            let step = match wait_kind {
                0 => Poll::Ready(Ok(())),
                1 => Poll::Pending,
                _ => Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionAborted))),
            };
            ScriptWait {
                steps: VecDeque::from([step]),
                polls: Arc::clone(&wait_polls),
            }
        },
    );
    if send_calls > MAX_POLL_SEND_RETRIES {
        return Err("poll_send_loop exceeded MAX_POLL_SEND_RETRIES".to_owned());
    }
    if matches!(poll_res, Poll::Ready(_)) && wait.is_some() {
        return Err("poll_send_loop returned Ready while retaining wait_writable".to_owned());
    }
    if matches!(poll_res, Poll::Pending) && wait.is_none() && !woken.0.load(Ordering::Acquire) {
        return Err("poll_send_loop returned Pending without waiter or self-wake".to_owned());
    }

    // 3. should_record_io matrix.
    let kinds = [
        io::ErrorKind::WouldBlock,
        io::ErrorKind::Interrupted,
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::NetworkUnreachable,
        io::ErrorKind::BrokenPipe,
        io::ErrorKind::Other,
    ];
    for role in [DriverRole::Endpoint, DriverRole::Connection] {
        for op in [SocketOperation::Send, SocketOperation::Receive] {
            for kind in kinds {
                let rec = should_record_io(role, op, kind);
                if matches!(kind, io::ErrorKind::Interrupted) && rec {
                    return Err("Interrupted must never be fatal".to_owned());
                }
                if matches!(
                    (op, kind),
                    (SocketOperation::Send, io::ErrorKind::WouldBlock)
                        | (SocketOperation::Receive, io::ErrorKind::ConnectionReset)
                ) && rec
                {
                    return Err("transient UDP error recorded as fatal".to_owned());
                }
            }
        }
    }

    // 4. Driver / child / HandleOwner cascade.
    let ep = Driver::endpoint();
    let conn = ep.connection();
    let owner = HandleOwner {
        driver: conn.clone(),
    };
    let exit_mode = cur.u8() % 4;
    match exit_mode {
        0 => ep.record_finished(None),
        1 => ep.record_io(io::Error::from(io::ErrorKind::NetworkDown)),
        2 => ep.record_stopped(),
        _ => {
            conn.remember_close_reason(Some(ConnectionError::LocallyClosed));
            conn.record_finished(None);
        }
    }
    match exit_mode {
        0 => {
            if conn.outcome().is_some() {
                return Err("normal endpoint finish cascaded into connection".to_owned());
            }
        }
        1 | 2 => {
            if !matches!(
                conn.outcome().as_deref(),
                Some(DriverTermination::EndpointLost(_))
            ) {
                return Err("abnormal endpoint exit did not cascade as EndpointLost".to_owned());
            }
        }
        _ => {
            if !matches!(
                conn.outcome().as_deref(),
                Some(DriverTermination::Finished(Some(
                    ConnectionError::LocallyClosed
                )))
            ) {
                return Err("remembered close reason lost".to_owned());
            }
        }
    }
    ep.mark_disposed();
    conn.mark_disposed();
    drop(owner);
    let mut disposed_fut = std::pin::pin!(ep.disposed());
    if disposed_fut.as_mut().poll(&mut cx).is_pending() {
        return Err("ep.disposed() stayed pending after mark_disposed".to_owned());
    }
    let mut handles_fut = std::pin::pin!(conn.handles_disposed());
    if handles_fut.as_mut().poll(&mut cx).is_pending() {
        return Err("conn.handles_disposed() stayed pending after HandleOwner drop".to_owned());
    }
    Ok(())
}

// ── Track 1: QuicEndpoint lifecycle, GRO, backpressure, and disposal ────────

fn check_endpoint_lifecycle(data: &[u8]) -> Result<(), String> {
    let mut cur = Cursor::new(data);
    let use_v6 = cur.bool();
    let local = if use_v6 {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 40_000)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40_000)
    };
    let peer = if use_v6 {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 4433)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433)
    };
    let mismatched_peer = if use_v6 {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 4433)
    };

    let rt = ManualQuicRuntime::new();
    let sock = VirtualUdpSocket::new(local);
    let mut ep = aioduct::__fuzz::quic::endpoint::endpoint_new_with_rng_seed(
        make_endpoint_config(),
        Arc::clone(&sock) as Arc<dyn H3UdpSocket>,
        Arc::new(ArcManualRuntime(Arc::clone(&rt))),
        Some([cur.u8(); 32]),
    );

    if !matches!(
        ep.connect(peer, "localhost"),
        Err(ConnectError::NoDefaultClientConfig)
    ) {
        return Err("expected NoDefaultClientConfig before configuring client".to_owned());
    }
    ep.set_default_client_config(make_client_config());
    if !matches!(
        ep.connect(mismatched_peer, "localhost"),
        Err(ConnectError::InvalidRemoteAddress(_))
    ) {
        return Err("expected InvalidRemoteAddress for mismatched IP family".to_owned());
    }

    let driver = ep.driver().clone();
    let conn_handle = ep.connect(peer, "localhost").ok();
    sock.ignored_recv_errors_remaining
        .store(usize::from(cur.u8() % 3), Ordering::Release);
    sock.empty_recvs_remaining
        .store(usize::from(cur.u8() % 3), Ordering::Release);
    sock.tx_blocked.store(cur.bool(), Ordering::Release);

    // Inject GRO-coalesced and malformed datagrams.
    let burst = usize::from(cur.u8() % 6);
    for _ in 0..burst {
        let len = usize::from(cur.u8() % 64);
        let payload = cur.take(len).to_vec();
        let stride = match cur.u8() % 4 {
            0 => 0,
            1 => 8,
            2 => payload.len().max(1),
            _ => 2048,
        };
        let ecn = EcnCodepoint::from_bits(cur.u8());
        sock.push_rx_meta(peer, payload, stride, ecn, Some(local.ip()));
    }
    rt.poll_all();

    match cur.u8() % 3 {
        0 => {
            // Fatal receive error must release EndpointDriver's socket Arc
            // BEFORE `disposed()` resolves, and once `ep`/`conn_handle` drop
            // no socket references remain anywhere.
            *sock.fail_recv.lock() = Some(io::ErrorKind::NetworkDown);
            let (waker, _) = flag_waker();
            let mut cx = Context::from_waker(&waker);
            let before_drop = Arc::strong_count(&sock);
            sock.rx_waker.wake();
            rt.poll_all();
            let mut disposed_fut = std::pin::pin!(driver.disposed());
            if disposed_fut.as_mut().poll(&mut cx).is_ready()
                && Arc::strong_count(&sock) >= before_drop
            {
                return Err(
                    "socket Arc count did not drop after endpoint driver disposed".to_owned(),
                );
            }
            if let Some(conn) = conn_handle {
                drop(conn);
            }
            ep.close(VarInt::from_u32(0), b"fatal");
            if !matches!(
                ep.connect(peer, "localhost"),
                Err(ConnectError::EndpointStopping)
            ) {
                return Err("connect succeeded after closing endpoint".to_owned());
            }
            drop(ep);
            rt.poll_all();
            rt.clear_tasks();
            if Arc::strong_count(&sock) != 1 {
                return Err("socket Arc still retained after endpoint teardown".to_owned());
            }
        }
        1 => {
            // Early driver drop records Stopped.
            drop(conn_handle);
            drop(ep);
            rt.drop_task(0);
            if !matches!(
                driver.outcome().as_deref(),
                Some(DriverTermination::Stopped)
            ) {
                return Err("early dropped EndpointDriver did not record Stopped".to_owned());
            }
        }
        _ => {
            // Normal close & idle drain.
            drop(conn_handle);
            ep.close(VarInt::from_u32(0x100), b"done");
            drop(ep);
            rt.poll_all();
        }
    }
    rt.clear_tasks();
    Ok(())
}

// ── Track 2: Full 1-RTT QuicConnection + streams + perturbations ────────────

fn check_connection_and_streams(data: &[u8]) -> Result<(), String> {
    let mut cur = Cursor::new(data);
    let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41_000);
    let server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433);
    let rt = ManualQuicRuntime::new();
    let client_sock = VirtualUdpSocket::new(client_addr);
    client_sock
        .max_tx_segments
        .store(usize::from(cur.u8() % 4) + 1, Ordering::Release);

    let mut ep = aioduct::__fuzz::quic::endpoint::endpoint_new_with_rng_seed(
        make_endpoint_config(),
        Arc::clone(&client_sock) as Arc<dyn H3UdpSocket>,
        Arc::new(ArcManualRuntime(Arc::clone(&rt))),
        Some([0x11; 32]),
    );
    ep.set_default_client_config(make_client_config());

    let mut server_ep = Endpoint::new(
        Arc::new(make_endpoint_config()),
        Some(Arc::new(make_server_config())),
        false,
        Some([0x22; 32]),
    );
    let mut server_conn: Option<(ConnectionHandle, Connection)> = None;

    let mut connecting = ep
        .connect(server_addr, "localhost")
        .map_err(|e| format!("initial connect failed: {e:?}"))?;
    let _ = connecting.driver();
    let (waker, _) = flag_waker();
    let mut cx = Context::from_waker(&waker);

    let mut client_conn: Option<QuicConnection> = None;
    for _ in 0..8 {
        pump_pair(
            &rt,
            &client_sock,
            server_addr,
            &mut server_ep,
            &mut server_conn,
            0,
        );
        if let Poll::Ready(res) = Pin::new(&mut connecting).poll(&mut cx) {
            client_conn = Some(res.map_err(|e| format!("handshake failed: {e:?}"))?);
            break;
        }
        rt.advance(Duration::from_millis(20));
    }
    let Some(conn) = client_conn else {
        rt.clear_tasks();
        return Err("MockQuicCrypto failed to complete 1-RTT handshake".to_owned());
    };

    // Exercise connection accessors and attach_driver_task().
    let _ = conn.tx_flush_in_progress();
    let _ = conn.close_reason();
    let conn_driver = conn.driver().clone();
    conn.attach_driver_task(Box::pin(async {}));

    let mut send_streams: Vec<QuicSendStream> = Vec::new();
    let mut recv_streams: Vec<QuicRecvStream> = Vec::new();
    let mut stopped_waiters: Vec<QuicStopped> = Vec::new();
    let mut accept_bi: Option<QuicAcceptBi> = None;
    let mut accept_uni: Option<QuicAcceptUni> = None;

    let ops = usize::from(cur.u8() % 40) + 4;
    for _ in 0..ops {
        let op = cur.u8() % 18;
        match op {
            0 => {
                // Open client bi stream.
                let mut fut = std::pin::pin!(conn.open_bi());
                if let Poll::Ready(Ok((s, r))) = fut.as_mut().poll(&mut cx) {
                    send_streams.push(s);
                    recv_streams.push(r);
                }
            }
            1 => {
                // Open client uni stream.
                let mut fut = std::pin::pin!(conn.open_uni());
                if let Poll::Ready(Ok(s)) = fut.as_mut().poll(&mut cx) {
                    send_streams.push(s);
                }
            }
            2 => {
                // Server opens bi/uni stream.
                if let Some((_, sc)) = server_conn.as_mut() {
                    let dir = if cur.bool() { Dir::Bi } else { Dir::Uni };
                    if let Some(id) = sc.streams().open(dir) {
                        let _ = sc.send_stream(id).write(b"srv-hello");
                        if cur.bool() {
                            let _ = sc.send_stream(id).finish();
                        }
                    }
                }
            }
            3 => {
                // Poll or drop pending accept_bi.
                let ab = accept_bi.get_or_insert_with(|| conn.accept_bi());
                if let Poll::Ready(Ok((s, r))) = ab.poll_accept(&mut cx) {
                    send_streams.push(s);
                    recv_streams.push(r);
                    accept_bi = None;
                } else if cur.bool() {
                    accept_bi = None;
                }
            }
            4 => {
                // Poll or drop pending accept_uni.
                let au = accept_uni.get_or_insert_with(|| conn.accept_uni());
                if let Poll::Ready(Ok(r)) = au.poll_accept(&mut cx) {
                    recv_streams.push(r);
                    accept_uni = None;
                } else if cur.bool() {
                    accept_uni = None;
                }
            }
            5 => {
                // Write bytes to a client send stream.
                if let Some(s) = send_streams.first_mut() {
                    let _ = s.id();
                    let payload_len = usize::from(cur.u8() % 128);
                    let payload = cur.take(payload_len);
                    let _ = Pin::new(s).poll_write(&mut cx, payload);
                }
            }
            6 => {
                // Finish send stream.
                if let Some(s) = send_streams.first_mut() {
                    let _ = s.finish();
                }
            }
            7 => {
                // Reset send stream (wakes any QuicStopped waiters).
                if let Some(s) = send_streams.first_mut() {
                    let _ = s.reset(VarInt::from_u32(u32::from(cur.u8())));
                }
            }
            8 => {
                // Register stopped() waiter on send stream.
                if let Some(s) = send_streams.first() {
                    stopped_waiters.push(s.stopped());
                }
            }
            9 => {
                // Poll or drop stopped() waiter.
                if let Some(mut w) = stopped_waiters.pop() {
                    let res = Pin::new(&mut w).poll(&mut cx);
                    if res.is_pending() && cur.bool() {
                        stopped_waiters.push(w);
                    }
                }
            }
            10 => {
                // Read chunk from client recv stream.
                if let Some(r) = recv_streams.first_mut() {
                    let max_len = usize::from(cur.u8()).max(1);
                    let _ = r.poll_read_chunk(&mut cx, max_len);
                }
            }
            11 => {
                // Stop client recv stream.
                if let Some(r) = recv_streams.first_mut() {
                    let _ = r.stop(VarInt::from_u32(u32::from(cur.u8())));
                }
            }
            12 => {
                // Server reads/resets/stops accepted stream.
                if let Some((_, sc)) = server_conn.as_mut() {
                    let _ = sc.streams().accept(Dir::Bi);
                    let _ = sc.streams().accept(Dir::Uni);
                    let id = StreamId::new(Side::Client, Dir::Bi, 0);
                    let mut rs = sc.recv_stream(id);
                    if let Ok(mut chunks) = rs.read(true) {
                        while let Ok(Some(_)) = chunks.next(256) {}
                    }
                    if cur.bool() {
                        let _ = rs.stop(VarInt::from_u32(0x10b));
                    }
                    let mut ss = sc.send_stream(id);
                    if cur.bool() {
                        match ss.write(b"ack") {
                            Ok(_) | Err(WriteError::Blocked) => {}
                            Err(_) => {}
                        }
                    }
                }
            }
            13 => {
                // Network backpressure & EINTR.
                client_sock.tx_blocked.store(cur.bool(), Ordering::Release);
                client_sock
                    .eintr_sends_remaining
                    .store(usize::from(cur.u8() % 3), Ordering::Release);
            }
            14 => {
                // Virtual clock advance (RTT / PTO / idle).
                rt.advance(Duration::from_millis(u64::from(cur.u16() % 300)));
            }
            15 => {
                // Close from client or server.
                if cur.bool() {
                    conn.close(VarInt::from_u32(0x100), b"cli-close");
                } else if let Some((_, sc)) = server_conn.as_mut() {
                    sc.close(
                        rt.server_now(),
                        VarInt::from_u32(0x100),
                        Bytes::from_static(b"srv-close"),
                    );
                }
            }
            16 => {
                // Poll closed().
                let mut closed = std::pin::pin!(conn.closed());
                let _ = closed.as_mut().poll(&mut cx);
            }
            _ => {
                // Optional fatal send error.
                if cur.u8() == 0xFE {
                    *client_sock.fail_send.lock() = Some(io::ErrorKind::BrokenPipe);
                }
            }
        }
        pump_pair(
            &rt,
            &client_sock,
            server_addr,
            &mut server_ep,
            &mut server_conn,
            cur.u8() & 0x0F,
        );
    }

    // Teardown and verify no stuck handles/driver.
    drop(accept_bi);
    drop(accept_uni);
    drop(stopped_waiters);
    drop(send_streams);
    drop(recv_streams);
    conn.close(VarInt::from_u32(0x100), b"bye");
    drop(conn);
    ep.close(VarInt::from_u32(0x100), b"bye");
    drop(ep);
    for _ in 0..8 {
        pump_pair(
            &rt,
            &client_sock,
            server_addr,
            &mut server_ep,
            &mut server_conn,
            0,
        );
        rt.advance(Duration::from_millis(50));
    }
    let _ = conn_driver.outcome();
    rt.clear_tasks();
    Ok(())
}

// ── Track 3: Adversarial raw UDP datagrams into QuicEndpoint ────────────────

fn check_adversarial_datagrams(data: &[u8]) -> Result<(), String> {
    let mut cur = Cursor::new(data);
    let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42_000);
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433);
    let rt = ManualQuicRuntime::new();
    let sock = VirtualUdpSocket::new(local);
    let mut ep = QuicEndpoint::new(
        make_endpoint_config(),
        Arc::clone(&sock) as Arc<dyn H3UdpSocket>,
        Arc::new(ArcManualRuntime(Arc::clone(&rt))),
    );
    ep.set_default_client_config(make_client_config());

    let c1 = ep.connect(peer, "localhost").ok();
    let c2 = if cur.bool() {
        ep.connect(peer, "localhost").ok()
    } else {
        None
    };

    let count = usize::from(cur.u8() % 12) + 1;
    for _ in 0..count {
        let len = usize::from(cur.u8() % 96);
        let payload = cur.take(len).to_vec();
        let stride = usize::from(cur.u8() % 64);
        let port = 1000u16.saturating_add(u16::from(cur.u8()));
        let from = if cur.bool() {
            peer
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
        };
        let ecn = EcnCodepoint::from_bits(cur.u8());
        sock.push_rx_meta(from, payload, stride, ecn, Some(local.ip()));
        if cur.bool() {
            rt.advance(Duration::from_millis(u64::from(cur.u8())));
        }
        rt.poll_all();
    }

    drop(c1);
    drop(c2);
    ep.close(VarInt::from_u32(0), b"end");
    drop(ep);
    rt.poll_all();
    rt.clear_tasks();
    Ok(())
}

/// Dispatch across the four deterministic zero-TLS QUIC driver fuzz tracks.
pub fn fuzz_quic_driver(data: &[u8]) -> Result<(), String> {
    let Some((&track, rest)) = data.split_first() else {
        return Ok(());
    };
    match track % 4 {
        0 => check_udp_and_driver_state(rest),
        1 => check_endpoint_lifecycle(rest),
        2 => check_connection_and_streams(rest),
        _ => check_adversarial_datagrams(rest),
    }
}
