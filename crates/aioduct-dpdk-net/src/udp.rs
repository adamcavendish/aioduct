use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::ops::RangeInclusive;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use aioduct::{
    EcnCodepoint, H3UdpSender, H3UdpSocket, UdpRecvMeta as RecvMeta, UdpTransmit as Transmit,
};
use atomic_waker::AtomicWaker;
use parking_lot::{Mutex, RwLock};

use crate::arp::ArpTable;
use crate::error::AioductDpdkNetError;

/// Inbound UDP datagram delivered from the packet engine to a [`DpdkUdpSocket`].
///
/// Holds the backing Ethernet frame buffer directly so the packet engine can move
/// received buffers to the socket without an intermediate payload copy.
#[derive(Clone, Debug)]
pub struct UdpRxDatagram {
    /// Remote sender address.
    pub src: SocketAddr,
    /// Local destination IPv4 address.
    pub dst_ip: Ipv4Addr,
    /// Optional ECN codepoint from the IPv4 header.
    pub ecn: Option<EcnCodepoint>,
    /// Backing frame buffer (owned so it can be recycled back to [`crate::PacketDevice`]).
    pub buffer: Vec<u8>,
    /// Byte offset of the UDP payload within `buffer`.
    pub payload_offset: usize,
    /// Length of the UDP payload in bytes.
    pub payload_len: usize,
}

impl UdpRxDatagram {
    /// Borrow the UDP payload slice inside `buffer`.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        let end = self
            .payload_offset
            .saturating_add(self.payload_len)
            .min(self.buffer.len());
        let start = self.payload_offset.min(end);
        &self.buffer[start..end]
    }
}

/// Outbound UDP datagram enqueued by a [`DpdkUdpSocket`] for transmission by the packet engine.
#[derive(Clone, Debug)]
pub struct UdpTxDatagram {
    /// Local UDP source port.
    pub src_port: u16,
    /// Destination IPv4 address and UDP port.
    pub dst: SocketAddrV4,
    /// Optional ECN codepoint to stamp on the IPv4 header.
    pub ecn: Option<EcnCodepoint>,
    /// UDP payload bytes.
    pub payload: Vec<u8>,
}

/// Lifecycle notification emitted when a UDP port is bound or released on a worker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum UdpPortEvent {
    /// A new UDP socket bound `port`.
    Bound(u16),
    /// A previously bound UDP socket on `port` was dropped and reclaimed.
    Released(u16),
}

#[derive(Debug)]
struct RingState<T> {
    items: VecDeque<T>,
    writers: HashMap<usize, Waker>,
}

/// Safe, bounded, batch-draining ring buffer paired with wakers for async readiness.
#[derive(Debug)]
pub struct BoundedRing<T> {
    capacity: usize,
    queue: Mutex<RingState<T>>,
    readable: AtomicWaker,
}

impl<T> BoundedRing<T> {
    /// Create a bounded ring with at least `capacity` slots.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            capacity,
            queue: Mutex::new(RingState {
                items: VecDeque::with_capacity(capacity.min(4096)),
                writers: HashMap::new(),
            }),
            readable: AtomicWaker::new(),
        }
    }

    /// Push a single item if capacity allows; returns `Err(item)` when full.
    pub fn try_push(&self, item: T) -> Result<(), T> {
        let mut guard = self.queue.lock();
        if guard.items.len() >= self.capacity {
            return Err(item);
        }
        guard.items.push_back(item);
        drop(guard);
        self.readable.wake();
        Ok(())
    }

    /// Atomically push all items yielded by `iter` (`exact_len` items) or push none.
    ///
    /// Returns `true` if all items were enqueued, or `false` if free capacity was insufficient.
    pub fn try_push_batch<I>(&self, exact_len: usize, iter: I) -> bool
    where
        I: IntoIterator<Item = T>,
    {
        let mut guard = self.queue.lock();
        if self.capacity.saturating_sub(guard.items.len()) < exact_len {
            return false;
        }
        guard.items.extend(iter);
        drop(guard);
        self.readable.wake();
        true
    }

    /// Atomically push all items from `items` (`exact_len` items) if free capacity allows.
    ///
    /// Returns `true` if all items were enqueued (consuming them from `items`),
    /// or `false` if free capacity was insufficient (leaving `items` intact).
    pub fn try_push_slice(&self, items: &mut [Option<T>]) -> bool {
        let exact_len = items.len();
        let mut guard = self.queue.lock();
        if self.capacity.saturating_sub(guard.items.len()) < exact_len {
            return false;
        }
        for slot in items.iter_mut() {
            if let Some(item) = slot.take() {
                guard.items.push_back(item);
            }
        }
        drop(guard);
        self.readable.wake();
        true
    }

    /// Push up to remaining capacity from `items`, dropping any overflow.
    pub fn push_recycle_batch(&self, items: &mut Vec<T>) {
        if items.is_empty() {
            return;
        }
        let mut guard = self.queue.lock();
        let avail = self.capacity.saturating_sub(guard.items.len());
        let take = avail.min(items.len());
        if take > 0 {
            guard.items.extend(items.drain(..take));
        }
        items.clear();
    }

    /// Push recycled items from a stack slice of `Option<T>` without heap allocation.
    pub fn push_recycle_slice(&self, items: &mut [Option<T>]) {
        if items.is_empty() {
            return;
        }
        let mut guard = self.queue.lock();
        let mut avail = self.capacity.saturating_sub(guard.items.len());
        for slot in items.iter_mut() {
            if let Some(item) = slot.take()
                && avail > 0
            {
                guard.items.push_back(item);
                avail -= 1;
            }
        }
    }

    /// Pop up to `dst.len()` recycled items into `dst` without heap allocation.
    pub fn pop_recycle_slice(&self, dst: &mut [Option<T>]) -> usize {
        if dst.is_empty() {
            return 0;
        }
        let mut guard = self.queue.lock();
        let mut popped = 0usize;
        for slot in dst.iter_mut() {
            if let Some(item) = guard.items.pop_front() {
                *slot = Some(item);
                popped += 1;
            } else {
                break;
            }
        }
        popped
    }

    /// Drain up to `max` items without waking writers (for buffer recycle rings).
    pub fn drain_recycle_into(&self, out: &mut Vec<T>, max: usize) -> usize {
        let mut guard = self.queue.lock();
        let take = guard.items.len().min(max);
        if take == 0 {
            return 0;
        }
        out.extend(guard.items.drain(..take));
        take
    }

    /// Push as many items as fit from `items` into the ring, waking readable once.
    ///
    /// Returns `(pushed, dropped)`.
    pub fn push_batch_partial(&self, items: &mut Vec<T>) -> (usize, usize) {
        if items.is_empty() {
            return (0, 0);
        }
        let mut guard = self.queue.lock();
        let avail = self.capacity.saturating_sub(guard.items.len());
        let take = avail.min(items.len());
        let dropped = items.len() - take;
        if take > 0 {
            guard.items.extend(items.drain(..take));
        }
        items.clear();
        drop(guard);
        if take > 0 {
            self.readable.wake();
        }
        (take, dropped)
    }

    /// Drain up to `max` items into `out`, waking any parked writer if space freed up.
    pub fn drain_into(&self, out: &mut Vec<T>, max: usize) -> usize {
        let mut guard = self.queue.lock();
        let take = guard.items.len().min(max);
        if take == 0 {
            return 0;
        }
        out.extend(guard.items.drain(..take));
        let writers = std::mem::take(&mut guard.writers);
        drop(guard);
        for waker in writers.into_values() {
            waker.wake();
        }
        take
    }

    /// Pop a single item if available.
    pub fn try_pop(&self) -> Option<T> {
        self.queue.lock().items.pop_front()
    }

    /// Inspect and pop items under the ring lock using `try_take`, returning how many
    /// items were taken, or `Poll::Pending` after registering `cx.waker()` if empty.
    pub fn poll_pop_where<F>(&self, cx: &mut Context<'_>, mut try_take: F) -> Poll<usize>
    where
        F: FnMut(&mut VecDeque<T>) -> usize,
    {
        let mut guard = self.queue.lock();
        let mut taken = try_take(&mut guard.items);
        if taken == 0 {
            self.readable.register(cx.waker());
            taken = try_take(&mut guard.items);
        }
        drop(guard);
        if taken > 0 {
            Poll::Ready(taken)
        } else {
            Poll::Pending
        }
    }

    /// Poll until at least `min_slots` slots are available for writing.
    pub fn poll_writable(&self, cx: &mut Context<'_>, min_slots: usize) -> Poll<()> {
        self.poll_writer(cx, min_slots, 0)
    }

    fn poll_writer(&self, cx: &mut Context<'_>, min_slots: usize, id: usize) -> Poll<()> {
        let needed = min_slots.clamp(1, self.capacity);
        let mut state = self.queue.lock();
        if self.capacity.saturating_sub(state.items.len()) >= needed {
            return Poll::Ready(());
        }
        // Register under the same lock as the capacity check and drain.
        let previous = state.writers.insert(id, cx.waker().clone());
        drop(state);
        drop(previous);
        Poll::Pending
    }

    /// Return the current number of queued items.
    #[must_use]
    pub fn len(&self) -> usize {
        self.queue.lock().items.len()
    }

    /// Return `true` when no items are queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

pub(crate) struct UdpSlotShared {
    pub(crate) local_addr: SocketAddrV4,
    pub(crate) rx_ring: BoundedRing<UdpRxDatagram>,
    pub(crate) tx_ring: BoundedRing<UdpTxDatagram>,
    pub(crate) rx_recycle: BoundedRing<Vec<u8>>,
    pub(crate) tx_recycle: BoundedRing<Vec<u8>>,
    pub(crate) driver_waker: Arc<AtomicWaker>,
    pub(crate) any_closed: Arc<AtomicBool>,
    pub(crate) max_payload_len: Arc<AtomicUsize>,
    pub(crate) max_transmit_segments: usize,
    pub(crate) max_receive_segments: usize,
    pub(crate) closed: AtomicBool,
    next_poller: AtomicUsize,
    static_routes: Option<Arc<RwLock<ArpTable>>>,
}

impl UdpSlotShared {
    fn check_open(&self) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        Ok(())
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let writers = std::mem::take(&mut self.tx_ring.queue.lock().writers);
        for waker in writers.into_values() {
            waker.wake();
        }
        self.rx_ring.readable.wake();
    }
}

/// User-space UDP socket backed by bounded safe rings implementing [`aioduct::H3UdpSocket`].
pub struct DpdkUdpSocket {
    shared: Arc<UdpSlotShared>,
}

impl fmt::Debug for DpdkUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpdkUdpSocket")
            .field("local_addr", &self.shared.local_addr)
            .field(
                "max_payload_len",
                &self.shared.max_payload_len.load(Ordering::Relaxed),
            )
            .field("max_transmit_segments", &self.shared.max_transmit_segments)
            .finish()
    }
}

impl DpdkUdpSocket {
    pub(crate) fn new(shared: Arc<UdpSlotShared>) -> Self {
        Self { shared }
    }

    /// Return the local IPv4 socket address bound to this socket.
    #[must_use]
    pub fn bound_addr(&self) -> SocketAddrV4 {
        self.shared.local_addr
    }

    /// Create a standalone writability poller for server-side `quinn::AsyncUdpSocket`
    /// test/probe harnesses backed by this socket.
    #[cfg(feature = "__server-test")]
    #[doc(hidden)]
    #[must_use]
    pub fn create_writable_poller(self: Arc<Self>) -> DpdkUdpPoller {
        DpdkUdpPoller {
            slot: WriterSlotGuard::new(Arc::clone(&self.shared)),
        }
    }
}

impl Drop for DpdkUdpSocket {
    fn drop(&mut self) {
        self.shared.close();
        self.shared.any_closed.store(true, Ordering::Release);
        self.shared.driver_waker.wake();
    }
}

struct WriterSlotGuard {
    id: usize,
    shared: Arc<UdpSlotShared>,
}

impl WriterSlotGuard {
    fn new(shared: Arc<UdpSlotShared>) -> Self {
        let id = shared.next_poller.fetch_add(1, Ordering::Relaxed);
        Self { id, shared }
    }
}

impl Drop for WriterSlotGuard {
    fn drop(&mut self) {
        let removed = self.shared.tx_ring.queue.lock().writers.remove(&self.id);
        drop(removed);
    }
}

/// Writability poller for [`DpdkUdpSocket`] used solely by internal
/// `quinn::AsyncUdpSocket` test/probe server harnesses.
#[cfg(feature = "__server-test")]
#[doc(hidden)]
pub struct DpdkUdpPoller {
    slot: WriterSlotGuard,
}

#[cfg(feature = "__server-test")]
impl fmt::Debug for DpdkUdpPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpdkUdpPoller")
            .field("local_addr", &self.slot.shared.local_addr)
            .finish()
    }
}

#[cfg(feature = "__server-test")]
impl DpdkUdpPoller {
    /// Poll until this socket's TX ring has space for a transmit batch.
    pub fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let ready = self.slot.shared.tx_ring.poll_writer(
            cx,
            self.slot.shared.max_transmit_segments,
            self.slot.id,
        );
        // A close racing registration either wakes this poller or is observed here.
        self.slot.shared.check_open()?;
        ready.map(Ok)
    }
}

struct DpdkUdpSender {
    slot: WriterSlotGuard,
    socket: Arc<DpdkUdpSocket>,
}

impl fmt::Debug for DpdkUdpSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpdkUdpSender")
            .field("local_addr", &self.slot.shared.local_addr)
            .finish()
    }
}

impl H3UdpSender for DpdkUdpSender {
    fn poll_send(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        transmit: &Transmit<'_>,
    ) -> Poll<io::Result<()>> {
        const MAX_POLL_SEND_RETRIES: usize = 4;
        let needed = match transmit.segment_size {
            Some(seg) if seg > 0 && !transmit.contents.is_empty() => {
                transmit.contents.len().div_ceil(seg)
            }
            _ => 1,
        };
        for _ in 0..MAX_POLL_SEND_RETRIES {
            match self.socket.try_send(transmit) {
                Ok(()) => return Poll::Ready(Ok(())),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    if needed > self.slot.shared.tx_ring.capacity {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "UDP transmit batch exceeds DPDK TX ring capacity",
                        )));
                    }
                    let ready = self
                        .slot
                        .shared
                        .tx_ring
                        .poll_writer(cx, needed, self.slot.id);
                    self.slot.shared.check_open()?;
                    if ready.is_pending() {
                        return Poll::Pending;
                    }
                }
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl DpdkUdpSocket {
    /// Queue UDP datagrams, reporting [`AioductDpdkNetError::DatagramTooLarge`] when a
    /// segment exceeds the interface MTU. The [`H3UdpSocket`] adapter additionally
    /// handles MTU discovery probes as packet loss.
    pub fn try_send_datagrams(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.shared.check_open()?;
        let dst = match transmit.destination {
            SocketAddr::V4(v4) => v4,
            SocketAddr::V6(v6) => {
                if let Some(v4) = v6.ip().to_ipv4_mapped() {
                    SocketAddrV4::new(v4, v6.port())
                } else {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "DpdkUdpSocket currently supports IPv4 destinations only",
                    ));
                }
            }
        };

        if let Some(routes) = &self.shared.static_routes {
            let routes = routes.read();
            let next_hop = routes.next_hop(*dst.ip());
            if !routes.has_entry(next_hop) {
                return Err(io::Error::new(
                    io::ErrorKind::HostUnreachable,
                    format!("isolated UDP queue requires a static neighbor for {next_hop}"),
                ));
            }
        }
        let max_payload_len = self.shared.max_payload_len.load(Ordering::Relaxed);
        let seg_size = transmit
            .segment_size
            .filter(|&s| s > 0)
            .unwrap_or_else(|| transmit.contents.len().max(1));
        if seg_size > max_payload_len {
            let payload_len = seg_size;
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                AioductDpdkNetError::DatagramTooLarge {
                    payload_len,
                    max_payload_len,
                },
            ));
        }

        let src_port = self.shared.local_addr.port();
        let ecn = transmit.ecn;
        if transmit.contents.is_empty() {
            let datagram = UdpTxDatagram {
                src_port,
                dst,
                ecn,
                payload: Vec::new(),
            };
            if self.shared.tx_ring.try_push(datagram).is_err() {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            self.shared.driver_waker.wake();
            return Ok(());
        }

        let chunks = transmit.contents.chunks(seg_size);
        let count = chunks.len();
        if count <= 64 {
            let mut recycled_stack: [Option<Vec<u8>>; 64] = std::array::from_fn(|_| None);
            self.shared
                .tx_recycle
                .pop_recycle_slice(&mut recycled_stack[..count]);
            let mut staged: [Option<UdpTxDatagram>; 64] = std::array::from_fn(|_| None);
            for (i, chunk) in chunks.enumerate() {
                let mut payload = recycled_stack[i]
                    .take()
                    .unwrap_or_else(|| Vec::with_capacity(max_payload_len));
                payload.clear();
                payload.extend_from_slice(chunk);
                staged[i] = Some(UdpTxDatagram {
                    src_port,
                    dst,
                    ecn,
                    payload,
                });
            }
            if !self.shared.tx_ring.try_push_slice(&mut staged[..count]) {
                for i in 0..count {
                    if let Some(dgram) = staged[i].take() {
                        recycled_stack[i] = Some(dgram.payload);
                    }
                }
                self.shared
                    .tx_recycle
                    .push_recycle_slice(&mut recycled_stack[..count]);
                return Err(io::ErrorKind::WouldBlock.into());
            }
        } else {
            let mut staged = Vec::with_capacity(count);
            for chunk in chunks {
                let mut payload = self
                    .shared
                    .tx_recycle
                    .try_pop()
                    .unwrap_or_else(|| Vec::with_capacity(max_payload_len));
                payload.clear();
                payload.extend_from_slice(chunk);
                staged.push(UdpTxDatagram {
                    src_port,
                    dst,
                    ecn,
                    payload,
                });
            }
            if !self.shared.tx_ring.try_push_batch(count, staged) {
                return Err(io::ErrorKind::WouldBlock.into());
            }
        }
        self.shared.driver_waker.wake();
        Ok(())
    }
    /// Queue UDP datagrams for transmission, treating oversized single-datagram
    /// DPLPMTUD probes (RFC 9000 §14.3) as local packet loss.
    pub fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        // Match quinn-udp's EMSGSIZE handling for DPLPMTUD (RFC 9000 §14.3).
        // Oversized GSO batches and invalid lengths still return errors.
        match self.try_send_datagrams(transmit) {
            Err(error)
                if transmit.segment_size.is_none()
                    && matches!(
                        error
                            .get_ref()
                            .and_then(|e| e.downcast_ref::<AioductDpdkNetError>()),
                        Some(AioductDpdkNetError::DatagramTooLarge {
                            payload_len: 1201..=65507,
                            max_payload_len: 1200..
                        })
                    ) =>
            {
                Ok(())
            }
            result => result,
        }
    }
}

impl H3UdpSocket for DpdkUdpSocket {
    fn create_sender(self: Arc<Self>) -> Pin<Box<dyn H3UdpSender>> {
        let slot = WriterSlotGuard::new(Arc::clone(&self.shared));
        Box::pin(DpdkUdpSender { slot, socket: self })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let max_bufs = bufs.len().min(meta.len());
        if max_bufs == 0 {
            return Poll::Ready(Ok(0));
        }

        const MAX_POP: usize = 128;
        let gro_limit = self.shared.max_receive_segments.max(1);
        let mut popped: [Option<(usize, UdpRxDatagram)>; MAX_POP] = std::array::from_fn(|_| None);
        let mut popped_len = 0usize;
        let mut slots_used = 0usize;

        let poll = self.shared.rx_ring.poll_pop_where(cx, |queue| {
            let mut cur_slot = 0usize;
            let mut cur_len = 0usize;
            let mut cur_stride = 0usize;
            let mut cur_segs = 0usize;
            let mut cur_key: Option<(SocketAddr, Ipv4Addr, Option<EcnCodepoint>)> = None;
            let mut cur_sealed = false;

            while popped_len < MAX_POP {
                let Some(front) = queue.front() else {
                    break;
                };
                let key = (front.src, front.dst_ip, front.ecn);
                let plen = front.payload_len;

                let can_coalesce = cur_key == Some(key)
                    && !cur_sealed
                    && gro_limit > 1
                    && cur_segs < gro_limit
                    && plen > 0
                    && plen <= cur_stride
                    && cur_len.saturating_add(plen) <= bufs[cur_slot].len();

                if can_coalesce {
                    let Some(dgram) = queue.pop_front() else {
                        break;
                    };
                    cur_len += plen;
                    cur_segs += 1;
                    if plen < cur_stride {
                        cur_sealed = true;
                    }
                    popped[popped_len] = Some((cur_slot, dgram));
                    popped_len += 1;
                } else {
                    let next_slot = if cur_key.is_some() { cur_slot + 1 } else { 0 };
                    if next_slot >= max_bufs {
                        break;
                    }
                    let Some(dgram) = queue.pop_front() else {
                        break;
                    };
                    let copy_len = plen.min(bufs[next_slot].len());
                    cur_slot = next_slot;
                    cur_len = copy_len;
                    cur_stride = copy_len;
                    cur_segs = 1;
                    cur_key = Some(key);
                    cur_sealed = copy_len == 0;
                    slots_used = next_slot + 1;
                    popped[popped_len] = Some((cur_slot, dgram));
                    popped_len += 1;
                }
            }
            popped_len
        });

        self.shared.check_open()?;
        if matches!(poll, Poll::Pending) {
            return Poll::Pending;
        }

        // Copy payloads into caller's IoSliceMut buffers completely outside the ring lock.
        let mut used_bufs: [Option<Vec<u8>>; MAX_POP] = std::array::from_fn(|_| None);
        let mut cur_slot = usize::MAX;
        let mut cur_off = 0usize;
        for i in 0..popped_len {
            if let Some((slot_idx, mut datagram)) = popped[i].take() {
                let payload = datagram.payload();
                if slot_idx != cur_slot {
                    cur_slot = slot_idx;
                    let dst_buf = &mut bufs[slot_idx];
                    let copy_len = payload.len().min(dst_buf.len());
                    dst_buf[..copy_len].copy_from_slice(&payload[..copy_len]);
                    meta[slot_idx] = RecvMeta {
                        //= references/rfc/rfc768.txt
                        //# receive  operations  on the receive  ports that return the data octets
                        //# and an indication of source port and source address,
                        addr: datagram.src,
                        len: copy_len,
                        stride: copy_len.max(1),
                        ecn: datagram.ecn,
                        dst_ip: Some(IpAddr::V4(datagram.dst_ip)),
                    };
                    cur_off = copy_len;
                } else {
                    let dst_buf = &mut bufs[slot_idx];
                    let copy_len = payload.len().min(dst_buf.len().saturating_sub(cur_off));
                    dst_buf[cur_off..cur_off + copy_len].copy_from_slice(&payload[..copy_len]);
                    cur_off += copy_len;
                    meta[slot_idx].len = cur_off;
                }
                datagram.buffer.clear();
                used_bufs[i] = Some(datagram.buffer);
            }
        }
        self.shared
            .rx_recycle
            .push_recycle_slice(&mut used_bufs[..popped_len]);
        Poll::Ready(Ok(slots_used))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::V4(self.shared.local_addr))
    }

    fn max_transmit_segments(&self) -> usize {
        self.shared.max_transmit_segments
    }

    fn max_receive_segments(&self) -> usize {
        self.shared.max_receive_segments
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

/// Per-worker UDP socket binding and demultiplexing table.
pub struct UdpPortTable {
    local_ip: Ipv4Addr,
    ephemeral_start: u16,
    ephemeral_end: u16,
    next_ephemeral: u16,
    rx_ring_capacity: usize,
    tx_ring_capacity: usize,
    max_payload_len: Arc<AtomicUsize>,
    max_transmit_segments: usize,
    max_receive_segments: usize,
    driver_waker: Arc<AtomicWaker>,
    any_closed: Arc<AtomicBool>,
    single_slot: Option<(u16, Arc<UdpSlotShared>)>,
    slots: HashMap<u16, Arc<UdpSlotShared>>,
    events: VecDeque<UdpPortEvent>,
    pub(crate) static_routes: Option<Arc<RwLock<ArpTable>>>,
}

impl Drop for UdpPortTable {
    fn drop(&mut self) {
        for slot in self.slots.values() {
            slot.close();
        }
    }
}

/// Configuration for [`UdpPortTable`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct UdpPortTableConfig {
    /// Local IPv4 address bound to sockets in this table.
    pub local_ip: Ipv4Addr,
    /// Ephemeral UDP port slice allocated on `bind(None)`.
    pub ephemeral_ports: RangeInclusive<u16>,
    /// Per-socket RX ring capacity in datagrams.
    pub rx_ring_capacity: usize,
    /// Per-socket TX ring capacity in datagrams.
    pub tx_ring_capacity: usize,
    /// Maximum UDP payload size in bytes (`MTU - 28`).
    pub max_payload_len: usize,
    /// Maximum GSO transmit segments advertised by `max_transmit_segments`.
    pub max_transmit_segments: usize,
    /// Maximum software GRO receive segments coalesced per receive buffer.
    pub max_receive_segments: usize,
}

impl UdpPortTableConfig {
    /// Create a default UDP port table configuration for `local_ip` and `max_payload_len`.
    #[must_use]
    pub fn new(local_ip: Ipv4Addr, max_payload_len: usize) -> Self {
        Self {
            local_ip,
            ephemeral_ports: 20000..=60000,
            rx_ring_capacity: 2048,
            tx_ring_capacity: 2048,
            max_payload_len,
            max_transmit_segments: 16,
            max_receive_segments: 16,
        }
    }
}

impl UdpPortTable {
    /// Create a new per-worker UDP port table.
    #[must_use]
    pub fn new(config: UdpPortTableConfig, driver_waker: Arc<AtomicWaker>) -> Self {
        let start = *config.ephemeral_ports.start();
        let end = *config.ephemeral_ports.end();
        let max_transmit_segments = config.max_transmit_segments.max(1);
        let max_receive_segments = config.max_receive_segments.max(1);
        let tx_ring_capacity = config.tx_ring_capacity.max(max_transmit_segments * 4);
        Self {
            local_ip: config.local_ip,
            ephemeral_start: start,
            ephemeral_end: end,
            next_ephemeral: start,
            rx_ring_capacity: config.rx_ring_capacity.max(16),
            tx_ring_capacity,
            max_payload_len: Arc::new(AtomicUsize::new(config.max_payload_len)),
            max_transmit_segments,
            max_receive_segments,
            driver_waker,
            any_closed: Arc::new(AtomicBool::new(false)),
            single_slot: None,
            slots: HashMap::new(),
            events: VecDeque::new(),
            static_routes: None,
        }
    }

    /// Update the maximum UDP payload length enforced by all sockets in this table.
    pub fn set_max_payload_len(&self, max_payload_len: usize) {
        self.max_payload_len
            .store(max_payload_len, Ordering::Relaxed);
    }

    fn slot_for(&self, port: u16) -> Option<&Arc<UdpSlotShared>> {
        if let Some((single_port, ref slot)) = self.single_slot {
            return (single_port == port).then_some(slot);
        }
        self.slots.get(&port)
    }

    fn refresh_single_slot(&mut self) {
        if self.slots.len() == 1
            && let Some((&port, slot)) = self.slots.iter().next()
        {
            self.single_slot = Some((port, Arc::clone(slot)));
        } else {
            self.single_slot = None;
        }
    }

    /// Bind a specific UDP port (`Some(port)`) or allocate a free ephemeral port (`None`).
    pub fn bind(
        &mut self,
        requested_port: Option<u16>,
    ) -> Result<DpdkUdpSocket, AioductDpdkNetError> {
        self.reap_closed();
        let port = match requested_port {
            Some(0) | None => self.alloc_ephemeral()?,
            Some(p) => {
                if self.slots.contains_key(&p) {
                    return Err(AioductDpdkNetError::PortInUse { port: p });
                }
                p
            }
        };
        let shared = Arc::new(UdpSlotShared {
            local_addr: SocketAddrV4::new(self.local_ip, port),
            rx_ring: BoundedRing::new(self.rx_ring_capacity),
            tx_ring: BoundedRing::new(self.tx_ring_capacity),
            rx_recycle: BoundedRing::new(self.rx_ring_capacity),
            tx_recycle: BoundedRing::new(self.tx_ring_capacity),
            driver_waker: Arc::clone(&self.driver_waker),
            any_closed: Arc::clone(&self.any_closed),
            max_payload_len: Arc::clone(&self.max_payload_len),
            max_transmit_segments: self.max_transmit_segments,
            max_receive_segments: self.max_receive_segments,
            closed: AtomicBool::new(false),
            next_poller: AtomicUsize::new(1),
            static_routes: self.static_routes.clone(),
        });
        self.slots.insert(port, Arc::clone(&shared));
        self.refresh_single_slot();
        self.events.push_back(UdpPortEvent::Bound(port));
        Ok(DpdkUdpSocket::new(shared))
    }

    /// Reclaim any sockets dropped by their owners and emit [`UdpPortEvent::Released`].
    pub fn reap_closed(&mut self) -> usize {
        if !self.any_closed.swap(false, Ordering::AcqRel) {
            return 0;
        }
        let closed_ports: Vec<u16> = self
            .slots
            .iter()
            .filter_map(|(&port, slot)| slot.closed.load(Ordering::Acquire).then_some(port))
            .collect();
        for &port in &closed_ports {
            self.slots.remove(&port);
            self.events.push_back(UdpPortEvent::Released(port));
        }
        if !closed_ports.is_empty() {
            self.refresh_single_slot();
        }
        closed_ports.len()
    }

    /// Drain pending port bind/release events (e.g. for shared-NIC `rte_flow` steering).
    pub fn drain_events(&mut self, out: &mut Vec<UdpPortEvent>) -> usize {
        let count = self.events.len();
        out.extend(self.events.drain(..));
        count
    }

    /// Return `true` if there are queued bind/release port events waiting to be drained.
    #[must_use]
    pub fn has_events(&self) -> bool {
        !self.events.is_empty()
    }

    /// Deliver a batch of incoming UDP datagrams for `dst_port` with a single lock and wakeup.
    ///
    /// Returns `(delivered, dropped)`.
    pub fn deliver_rx_batch(
        &self,
        dst_port: u16,
        batch: &mut Vec<UdpRxDatagram>,
    ) -> (usize, usize) {
        let Some(slot) = self.slot_for(dst_port) else {
            let dropped = batch.len();
            batch.clear();
            return (0, dropped);
        };
        if slot.closed.load(Ordering::Acquire) {
            let dropped = batch.len();
            batch.clear();
            return (0, dropped);
        }
        slot.rx_ring.push_batch_partial(batch)
    }

    /// Drain consumed RX frame buffers back to the worker for `PacketDevice::recycle_rx_buf`.
    pub fn drain_rx_recycled(&self, out: &mut Vec<Vec<u8>>, max_total: usize) -> usize {
        if let Some((_, ref slot)) = self.single_slot {
            return slot.rx_recycle.drain_recycle_into(out, max_total);
        }
        let mut drained = 0usize;
        for slot in self.slots.values() {
            if drained >= max_total {
                break;
            }
            drained += slot.rx_recycle.drain_recycle_into(out, max_total - drained);
        }
        drained
    }

    /// Return consumed TX payload buffers for `src_port` to its recycle ring.
    pub fn recycle_tx_payloads(&self, src_port: u16, bufs: &mut Vec<Vec<u8>>) {
        if let Some(slot) = self.slot_for(src_port) {
            slot.tx_recycle.push_recycle_batch(bufs);
        } else {
            bufs.clear();
        }
    }

    /// Return `true` if `dst_port` has an active, non-closed socket.
    #[must_use]
    pub fn has_active_port(&self, dst_port: u16) -> bool {
        self.slot_for(dst_port)
            .is_some_and(|s| !s.closed.load(Ordering::Acquire))
    }

    /// Drain up to `max_total` outbound UDP datagrams across all active sockets.
    pub fn drain_tx(&self, out: &mut Vec<UdpTxDatagram>, max_total: usize) -> usize {
        if let Some((_, ref slot)) = self.single_slot {
            if slot.closed.load(Ordering::Acquire) {
                return 0;
            }
            return slot.tx_ring.drain_into(out, max_total);
        }
        let mut drained = 0usize;
        for slot in self.slots.values() {
            if drained >= max_total {
                break;
            }
            if slot.closed.load(Ordering::Acquire) {
                continue;
            }
            let remaining = max_total - drained;
            drained += slot.tx_ring.drain_into(out, remaining);
        }
        drained
    }

    /// Return the number of currently active bound UDP sockets.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.slots.len()
    }

    /// Return the local UDP ports currently tracked in this table.
    #[must_use]
    pub fn active_ports(&self) -> Vec<u16> {
        self.slots.keys().copied().collect()
    }

    fn alloc_ephemeral(&mut self) -> Result<u16, AioductDpdkNetError> {
        let span = usize::from(self.ephemeral_end.saturating_sub(self.ephemeral_start)) + 1;
        for _ in 0..span {
            let candidate = self.next_ephemeral;
            self.next_ephemeral = if candidate >= self.ephemeral_end {
                self.ephemeral_start
            } else {
                candidate + 1
            };
            if !self.slots.contains_key(&candidate) {
                return Ok(candidate);
            }
        }
        Err(AioductDpdkNetError::EphemeralPortsExhausted)
    }
}

#[cfg(test)]
mod tests {
    use std::task::Waker;

    use super::*;

    #[test]
    fn bounded_ring_atomic_batch_rejects_partial_push() {
        let ring = BoundedRing::<u32>::new(3);
        assert!(ring.try_push_batch(2, [1, 2]));
        assert!(!ring.try_push_batch(2, [3, 4]));
        assert_eq!(ring.len(), 2);
        let mut out = Vec::new();
        assert_eq!(ring.drain_into(&mut out, 8), 2);
        assert_eq!(out, vec![1, 2]);
    }

    #[test]
    fn h3_udp_discards_oversized_probes_but_raw_udp_reports_the_error() {
        let mut table = UdpPortTable::new(
            UdpPortTableConfig::new(Ipv4Addr::LOCALHOST, 1272),
            Arc::new(AtomicWaker::new()),
        );
        let socket = table.bind(None).unwrap();
        let mut tx = Transmit {
            destination: (Ipv4Addr::LOCALHOST, 443).into(),
            ecn: None,
            contents: &[0; 1326],
            segment_size: None,
            src_ip: None,
        };
        assert_eq!(
            socket.try_send_datagrams(&tx).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        socket.try_send(&tx).unwrap();
        assert_eq!(table.drain_tx(&mut Vec::new(), 1), 0);
        tx.segment_size = Some(1326);
        assert_eq!(
            socket.try_send(&tx).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn gso_transmit_splits_into_mtu_datagrams_and_reclaims_port_on_drop() {
        let waker = Arc::new(AtomicWaker::new());
        let mut table = UdpPortTable::new(
            UdpPortTableConfig {
                local_ip: Ipv4Addr::new(10, 0, 0, 1),
                ephemeral_ports: 40000..=40003,
                rx_ring_capacity: 16,
                tx_ring_capacity: 64,
                max_payload_len: 1472,
                max_transmit_segments: 8,
                max_receive_segments: 16,
            },
            waker,
        );
        let sock = table.bind(None).unwrap();
        let port = sock.bound_addr().port();
        assert_eq!(port, 40000);

        let data = vec![0x77u8; 2500];
        let tx = Transmit {
            destination: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 443)),
            ecn: Some(EcnCodepoint::Ect0),
            contents: &data,
            segment_size: Some(1200),
            src_ip: None,
        };
        sock.try_send(&tx).unwrap();

        let mut drained = Vec::new();
        assert_eq!(table.drain_tx(&mut drained, 16), 3);
        assert_eq!(drained[0].payload.len(), 1200);
        assert_eq!(drained[1].payload.len(), 1200);
        assert_eq!(drained[2].payload.len(), 100);
        assert_eq!(drained[0].ecn, Some(EcnCodepoint::Ect0));

        drop(sock);
        assert_eq!(table.reap_closed(), 1);
        let mut events = Vec::new();
        table.drain_events(&mut events);
        assert_eq!(
            events,
            vec![UdpPortEvent::Bound(40000), UdpPortEvent::Released(40000)]
        );
    }

    #[test]
    fn poll_recv_coalesces_uniform_segments_with_software_gro_and_seals_on_short_tail() {
        let waker = Arc::new(AtomicWaker::new());
        let mut table = UdpPortTable::new(
            UdpPortTableConfig {
                local_ip: Ipv4Addr::new(10, 0, 0, 1),
                ephemeral_ports: 40000..=40003,
                rx_ring_capacity: 32,
                tx_ring_capacity: 64,
                max_payload_len: 1472,
                max_transmit_segments: 8,
                max_receive_segments: 4,
            },
            waker,
        );
        let sock = table.bind(Some(4433)).unwrap();
        let src_a = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 50000));
        let src_b = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 50001));
        let dst_ip = Ipv4Addr::new(10, 0, 0, 1);

        // Two full 1200B packets + one trailing 300B packet from src_a => single GRO slot,
        // followed by a fourth 1200B packet from src_a (new slot because prior sealed) and src_b.
        let mut batch = vec![
            UdpRxDatagram {
                src: src_a,
                dst_ip,
                ecn: Some(EcnCodepoint::Ect0),
                buffer: vec![0x11; 1200],
                payload_offset: 0,
                payload_len: 1200,
            },
            UdpRxDatagram {
                src: src_a,
                dst_ip,
                ecn: Some(EcnCodepoint::Ect0),
                buffer: vec![0x22; 1200],
                payload_offset: 0,
                payload_len: 1200,
            },
            UdpRxDatagram {
                src: src_a,
                dst_ip,
                ecn: Some(EcnCodepoint::Ect0),
                buffer: vec![0x33; 300],
                payload_offset: 0,
                payload_len: 300,
            },
            UdpRxDatagram {
                src: src_a,
                dst_ip,
                ecn: Some(EcnCodepoint::Ect0),
                buffer: vec![0x44; 1200],
                payload_offset: 0,
                payload_len: 1200,
            },
            UdpRxDatagram {
                src: src_b,
                dst_ip,
                ecn: Some(EcnCodepoint::Ect0),
                buffer: vec![0x55; 1200],
                payload_offset: 0,
                payload_len: 1200,
            },
        ];
        assert_eq!(table.deliver_rx_batch(4433, &mut batch), (5, 0));

        let mut b0 = vec![0u8; 4 * 1500];
        let mut b1 = vec![0u8; 4 * 1500];
        let mut b2 = vec![0u8; 4 * 1500];
        let mut bufs = [
            IoSliceMut::new(&mut b0),
            IoSliceMut::new(&mut b1),
            IoSliceMut::new(&mut b2),
        ];
        let mut metas = [RecvMeta::default(); 3];
        let mut cx = Context::from_waker(Waker::noop());
        let slots = match sock.poll_recv(&mut cx, &mut bufs, &mut metas) {
            Poll::Ready(Ok(n)) => n,
            other => panic!("unexpected poll_recv result: {other:?}"),
        };
        assert_eq!(slots, 3);
        assert_eq!(metas[0].addr, src_a);
        assert_eq!(metas[0].len, 2700);
        assert_eq!(metas[0].stride, 1200);
        assert_eq!(&b0[0..1200], &vec![0x11; 1200][..]);
        assert_eq!(&b0[1200..2400], &vec![0x22; 1200][..]);
        assert_eq!(&b0[2400..2700], &vec![0x33; 300][..]);

        assert_eq!(metas[1].addr, src_a);
        assert_eq!(metas[1].len, 1200);
        assert_eq!(metas[1].stride, 1200);
        assert_eq!(&b1[0..1200], &vec![0x44; 1200][..]);

        assert_eq!(metas[2].addr, src_b);
        assert_eq!(metas[2].len, 1200);
        assert_eq!(metas[2].stride, 1200);
        assert_eq!(&b2[0..1200], &vec![0x55; 1200][..]);
    }
}
