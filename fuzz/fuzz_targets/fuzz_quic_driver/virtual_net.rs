use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use aioduct::__fuzz::clock::MonoTime;
use aioduct::__fuzz::quic::bridge::QuinnInstantBridge;
use aioduct::__fuzz::quic::runtime::{BoxUnitFuture, QuicRuntime};
use aioduct::__fuzz::quic::udp::{ecn_from_proto, ecn_to_proto};
use aioduct::__fuzz::quic::udp_api::{
    EcnCodepoint, H3UdpSender, H3UdpSocket, UdpRecvMeta, UdpTransmit,
};
use atomic_waker::AtomicWaker;
use bytes::BytesMut;
use quinn_proto::{Connection, ConnectionHandle, DatagramEvent, Endpoint, Event};

use crate::mock_crypto::*;

// ── Virtual UDP socket and manual executor ──────────────────────────────────

#[derive(Debug)]
pub(crate) struct VirtualDatagram {
    from: SocketAddr,
    payload: Vec<u8>,
    stride: usize,
    ecn: Option<EcnCodepoint>,
    dst_ip: Option<IpAddr>,
}

pub(crate) type SentDatagram = (SocketAddr, Vec<u8>, Option<EcnCodepoint>);

#[derive(Debug)]
pub(crate) struct VirtualUdpSocket {
    pub(crate) local: SocketAddr,
    pub(crate) rx: FastMutex<VecDeque<VirtualDatagram>>,
    pub(crate) rx_waker: AtomicWaker,
    pub(crate) tx: FastMutex<VecDeque<SentDatagram>>,
    pub(crate) tx_blocked: AtomicBool,
    pub(crate) tx_waker: AtomicWaker,
    pub(crate) fail_send: FastMutex<Option<io::ErrorKind>>,
    pub(crate) fail_recv: FastMutex<Option<io::ErrorKind>>,
    pub(crate) eintr_sends_remaining: AtomicUsize,
    pub(crate) ignored_recv_errors_remaining: AtomicUsize,
    pub(crate) empty_recvs_remaining: AtomicUsize,
    pub(crate) max_mtu_payload: Option<usize>,
    pub(crate) max_tx_segments: AtomicUsize,
    pub(crate) max_rx_segments: AtomicUsize,
    pub(crate) tx_count: AtomicUsize,
}

impl VirtualUdpSocket {
    pub(crate) fn new(local: SocketAddr) -> Arc<Self> {
        Arc::new(Self {
            local,
            rx: FastMutex::new(VecDeque::new()),
            rx_waker: AtomicWaker::new(),
            tx: FastMutex::new(VecDeque::new()),
            tx_blocked: AtomicBool::new(false),
            tx_waker: AtomicWaker::new(),
            fail_send: FastMutex::new(None),
            fail_recv: FastMutex::new(None),
            eintr_sends_remaining: AtomicUsize::new(0),
            ignored_recv_errors_remaining: AtomicUsize::new(0),
            empty_recvs_remaining: AtomicUsize::new(0),
            max_mtu_payload: None,
            max_tx_segments: AtomicUsize::new(1),
            max_rx_segments: AtomicUsize::new(4),
            tx_count: AtomicUsize::new(0),
        })
    }

    fn push_rx(&self, from: SocketAddr, payload: Vec<u8>, ecn: Option<EcnCodepoint>) {
        let stride = payload.len().max(1);
        self.push_rx_meta(from, payload, stride, ecn, Some(self.local.ip()));
    }

    pub(crate) fn push_rx_meta(
        &self,
        from: SocketAddr,
        payload: Vec<u8>,
        stride: usize,
        ecn: Option<EcnCodepoint>,
        dst_ip: Option<IpAddr>,
    ) {
        self.rx.lock().push_back(VirtualDatagram {
            from,
            payload,
            stride,
            ecn,
            dst_ip,
        });
        self.rx_waker.wake();
    }

    fn pop_tx(&self) -> Option<SentDatagram> {
        let item = self.tx.lock().pop_front();
        if item.is_some() {
            self.tx_waker.wake();
        }
        item
    }
}

#[derive(Debug)]
struct VirtualSender(Arc<VirtualUdpSocket>);

impl H3UdpSender for VirtualSender {
    fn poll_send(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        transmit: &UdpTransmit<'_>,
    ) -> Poll<io::Result<()>> {
        let mut remaining = self.0.eintr_sends_remaining.load(Ordering::Acquire);
        while let Some(next) = remaining.checked_sub(1) {
            match self.0.eintr_sends_remaining.compare_exchange_weak(
                remaining,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Poll::Ready(Err(io::Error::from(io::ErrorKind::Interrupted))),
                Err(actual) => remaining = actual,
            }
        }
        if let Some(kind) = *self.0.fail_send.lock() {
            return Poll::Ready(Err(io::Error::from(kind)));
        }
        if self.0.tx_blocked.load(Ordering::Acquire) {
            self.0.tx_waker.register(cx.waker());
            if self.0.tx_blocked.load(Ordering::Acquire) {
                return Poll::Pending;
            }
        }
        if let Some(limit) = self.0.max_mtu_payload
            && transmit.segment_size.is_none()
            && transmit.contents.len() > limit
        {
            return Poll::Ready(Ok(()));
        }
        let seg_size = transmit
            .segment_size
            .filter(|&s| s > 0)
            .unwrap_or_else(|| transmit.contents.len().max(1));
        for chunk in transmit.contents.chunks(seg_size) {
            self.0.tx_count.fetch_add(1, Ordering::Relaxed);
            self.0
                .tx
                .lock()
                .push_back((transmit.destination, chunk.to_vec(), transmit.ecn));
        }
        Poll::Ready(Ok(()))
    }
}

impl H3UdpSocket for VirtualUdpSocket {
    fn create_sender(self: Arc<Self>) -> Pin<Box<dyn H3UdpSender>> {
        Box::pin(VirtualSender(self))
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [UdpRecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut ignored = self.ignored_recv_errors_remaining.load(Ordering::Acquire);
        while let Some(next) = ignored.checked_sub(1) {
            match self.ignored_recv_errors_remaining.compare_exchange_weak(
                ignored,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
                }
                Err(actual) => ignored = actual,
            }
        }
        let mut empties = self.empty_recvs_remaining.load(Ordering::Acquire);
        while let Some(next) = empties.checked_sub(1) {
            match self.empty_recvs_remaining.compare_exchange_weak(
                empties,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Poll::Ready(Ok(0)),
                Err(actual) => empties = actual,
            }
        }
        if let Some(kind) = *self.fail_recv.lock() {
            return Poll::Ready(Err(io::Error::from(kind)));
        }
        let mut rx = self.rx.lock();
        let mut count = 0usize;
        while count < bufs.len() && count < meta.len() {
            let Some(dgram) = rx.pop_front() else {
                break;
            };
            let copy_len = dgram.payload.len().min(bufs[count].len());
            bufs[count][..copy_len].copy_from_slice(&dgram.payload[..copy_len]);
            meta[count] = UdpRecvMeta {
                addr: dgram.from,
                len: copy_len,
                stride: dgram.stride,
                ecn: dgram.ecn,
                dst_ip: dgram.dst_ip,
            };
            count += 1;
        }
        if count > 0 {
            return Poll::Ready(Ok(count));
        }
        self.rx_waker.register(cx.waker());
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    fn max_transmit_segments(&self) -> usize {
        self.max_tx_segments.load(Ordering::Acquire).max(1)
    }

    fn max_receive_segments(&self) -> usize {
        self.max_rx_segments.load(Ordering::Acquire).max(1)
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

pub(crate) struct ManualQuicRuntime {
    now: FastMutex<MonoTime>,
    server_bridge: QuinnInstantBridge,
    tasks: FastMutex<Vec<Option<BoxUnitFuture>>>,
    timer_wakers: FastMutex<Vec<(MonoTime, Waker)>>,
}

impl fmt::Debug for ManualQuicRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManualQuicRuntime")
            .field("tasks", &self.tasks.lock().len())
            .finish_non_exhaustive()
    }
}

impl ManualQuicRuntime {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            now: FastMutex::new(MonoTime::ZERO),
            server_bridge: QuinnInstantBridge::new(MonoTime::ZERO),
            tasks: FastMutex::new(Vec::new()),
            timer_wakers: FastMutex::new(Vec::new()),
        })
    }

    pub(crate) fn server_now(&self) -> Instant {
        self.server_bridge.to_quinn(*self.now.lock())
    }

    pub(crate) fn advance(&self, delta: Duration) {
        let now = {
            let mut guard = self.now.lock();
            *guard = guard.saturating_add(delta);
            *guard
        };
        let due: Vec<Waker> = {
            let mut timers = self.timer_wakers.lock();
            let mut ready = Vec::new();
            let mut idx = 0;
            while idx < timers.len() {
                if timers[idx].0 <= now {
                    ready.push(timers.swap_remove(idx).1);
                } else {
                    idx += 1;
                }
            }
            ready
        };
        for w in due {
            w.wake();
        }
    }

    pub(crate) fn poll_all(&self) {
        let (waker, _flag) = flag_waker();
        let mut cx = Context::from_waker(&waker);
        for _ in 0..8 {
            let count = self.tasks.lock().len();
            for idx in 0..count {
                let task = self.tasks.lock()[idx].take();
                if let Some(mut fut) = task
                    && fut.as_mut().poll(&mut cx).is_pending()
                {
                    self.tasks.lock()[idx] = Some(fut);
                }
            }
        }
    }

    pub(crate) fn drop_task(&self, idx: usize) {
        let mut tasks = self.tasks.lock();
        if let Some(slot) = tasks.get_mut(idx) {
            let task = slot.take();
            drop(tasks);
            drop(task);
        }
    }

    pub(crate) fn clear_tasks(&self) {
        let drained: Vec<_> = self.tasks.lock().drain(..).collect();
        drop(drained);
    }
}

struct ManualSleep {
    rt: Arc<ManualQuicRuntime>,
    deadline: MonoTime,
}

impl Future for ManualSleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if *self.rt.now.lock() >= self.deadline {
            Poll::Ready(())
        } else {
            self.rt
                .timer_wakers
                .lock()
                .push((self.deadline, cx.waker().clone()));
            Poll::Pending
        }
    }
}

#[derive(Debug)]
pub(crate) struct ArcManualRuntime(pub(crate) Arc<ManualQuicRuntime>);

impl QuicRuntime for ArcManualRuntime {
    fn now(&self) -> MonoTime {
        *self.0.now.lock()
    }

    fn sleep_until(&self, deadline: MonoTime) -> BoxUnitFuture {
        Box::pin(ManualSleep {
            rt: Arc::clone(&self.0),
            deadline,
        })
    }

    fn spawn(&self, future: BoxUnitFuture) {
        self.0.tasks.lock().push(Some(future));
    }
}

pub(crate) fn pump_pair(
    rt: &ManualQuicRuntime,
    client_sock: &VirtualUdpSocket,
    server_addr: SocketAddr,
    server_ep: &mut Endpoint,
    server_conn: &mut Option<(ConnectionHandle, Connection)>,
    drop_mask: u8,
) {
    let mut tx_buf = Vec::new();
    let mut packet_idx = 0u8;
    for _ in 0..16 {
        rt.poll_all();
        let now = rt.server_now();
        let mut moved = false;

        while let Some((_dst, pkt, ecn)) = client_sock.pop_tx() {
            moved = true;
            if drop_mask != 0 && (drop_mask & (1u8 << (packet_idx % 8))) != 0 {
                packet_idx = packet_idx.wrapping_add(1);
                continue;
            }
            packet_idx = packet_idx.wrapping_add(1);
            tx_buf.clear();
            let proto_ecn = ecn_to_proto(ecn);
            match server_ep.handle(
                now,
                client_sock.local,
                Some(server_addr.ip()),
                proto_ecn,
                BytesMut::from(pkt.as_slice()),
                &mut tx_buf,
            ) {
                Some(DatagramEvent::NewConnection(incoming)) => {
                    if let Ok((handle, conn)) = server_ep.accept(incoming, now, &mut tx_buf, None) {
                        *server_conn = Some((handle, conn));
                    }
                }
                Some(DatagramEvent::ConnectionEvent(_, ev)) => {
                    if let Some((_, conn)) = server_conn.as_mut() {
                        conn.handle_event(ev);
                    }
                }
                Some(DatagramEvent::Response(tx)) => {
                    let end = tx.size.min(tx_buf.len());
                    client_sock.push_rx(
                        server_addr,
                        tx_buf[..end].to_vec(),
                        ecn_from_proto(tx.ecn),
                    );
                }
                None => {}
            }
        }

        if let Some((handle, conn)) = server_conn.as_mut() {
            conn.handle_timeout(now);
            while let Some(ev) = conn.poll_endpoint_events() {
                if let Some(conn_ev) = server_ep.handle_event(*handle, ev) {
                    conn.handle_event(conn_ev);
                }
            }
            while let Some(ev) = conn.poll() {
                if let Event::Stream(stream_ev) = ev {
                    let _ = stream_ev;
                }
            }
            for _ in 0..8 {
                tx_buf.clear();
                let Some(tx) = conn.poll_transmit(now, 1, &mut tx_buf) else {
                    break;
                };
                moved = true;
                let end = tx.size.min(tx_buf.len());
                client_sock.push_rx(server_addr, tx_buf[..end].to_vec(), ecn_from_proto(tx.ecn));
            }
        }

        if !moved {
            break;
        }
    }
    rt.poll_all();
}
