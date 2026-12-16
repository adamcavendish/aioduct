//! Socket readiness, flow ownership, and worker lifecycle without a native PMD.
use std::io::ErrorKind;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::task::{Context, Wake, Waker};
use std::time::{Duration, Instant};

use aioduct::H3UdpSocketFactory;
use aioduct_dpdk::{
    AioductDpdkError, DpdkWorker, FlowHook, HybridH3SocketFactory, HybridUdpSocket, NoopFlowHook,
    PollMode,
};
use aioduct_dpdk_net::{
    DpdkUdpSocket, LinkProfile, MacAddr, NetConfig, NetStack, OffloadCaps, PacketDevice, RxPacket,
    SimNetwork, TxPacket, UdpPortTable, UdpPortTableConfig,
};
use atomic_waker::AtomicWaker;
use quinn::{AsyncUdpSocket, Runtime, udp::Transmit};

const A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const MA: MacAddr = MacAddr([2, 0, 0, 0, 0, 1]);
const MB: MacAddr = MacAddr([2, 0, 0, 0, 0, 2]);

fn pkt(ip: Ipv4Addr) -> Transmit<'static> {
    Transmit {
        destination: (ip, 4433).into(),
        src_ip: None,
        ecn: None,
        contents: b"data",
        segment_size: None,
    }
}

fn small() -> (UdpPortTable, Arc<DpdkUdpSocket>) {
    let mut cfg = UdpPortTableConfig::new(A, 1472);
    cfg.max_transmit_segments = 1;
    cfg.tx_ring_capacity = 4;
    let mut t = UdpPortTable::new(cfg, Arc::new(AtomicWaker::new()));
    let s = Arc::new(t.bind(None).unwrap());
    (t, s)
}

#[derive(Default)]
struct Count(AtomicUsize);
impl Wake for Count {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, SeqCst);
    }
}

#[test]
fn all_pending_quinn_pollers_are_notified_after_tx_drain() {
    let (table, s) = small();
    for _ in 0..4 {
        s.try_send(&pkt(B)).unwrap()
    }
    let counts = [Arc::new(Count::default()), Arc::new(Count::default())];
    let mut pollers = [s.clone().create_io_poller(), s.clone().create_io_poller()];
    for (p, c) in pollers.iter_mut().zip(&counts) {
        let w = Waker::from(c.clone());
        assert!(
            p.as_mut()
                .poll_writable(&mut Context::from_waker(&w))
                .is_pending()
        );
    }
    assert_eq!(table.drain_tx(&mut vec![], 4), 4);
    let wakes = counts.each_ref().map(|x| x.0.load(SeqCst));
    assert!(wakes.iter().all(|n| *n > 0), "poller wakes = {wakes:?}");
}

#[tokio::test]
async fn kernel_connection_can_start_while_dpdk_is_full() {
    let (_table, s) = small();
    let k = quinn::TokioRuntime
        .wrap_udp_socket(std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
        .unwrap();
    let mut kp = k.clone().create_io_poller();
    std::future::poll_fn(|cx| kp.as_mut().poll_writable(cx))
        .await
        .unwrap();
    let hybrid = Arc::new(HybridUdpSocket::new(
        s,
        k,
        Arc::from(["10.0.0.0/24".parse().unwrap()]),
    ));
    let mut first = hybrid.clone().create_io_poller();
    let mut second = hybrid.clone().create_io_poller();
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..4 {
        assert!(first.as_mut().poll_writable(&mut cx).is_ready());
        hybrid.try_send(&pkt(B)).unwrap()
    }
    assert!(first.as_mut().poll_writable(&mut cx).is_ready());
    assert_eq!(
        hybrid.try_send(&pkt(B)).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );

    // Quinn checks this before try_send, even on an independent connection.
    let ready = second.as_mut().poll_writable(&mut cx);
    let sink = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut local = pkt(Ipv4Addr::LOCALHOST);
    local.destination = sink.local_addr().unwrap();
    hybrid.try_send(&local).unwrap();
    // A retry may move to another executor thread after the failed send.
    std::thread::spawn(move || {
        let mut cx = Context::from_waker(Waker::noop());
        assert!(first.as_mut().poll_writable(&mut cx).is_pending());
    })
    .join()
    .unwrap();
    assert!(
        ready.is_ready(),
        "second poller = {ready:?} while loopback try_send succeeded"
    );
}

#[derive(Default)]
struct Recorder {
    events: Mutex<Vec<String>>,
    stage: AtomicUsize,
}

impl FlowHook for Recorder {
    fn on_bind_udp(&self, p: u16) -> Result<(), AioductDpdkError> {
        self.events.lock().unwrap().push(format!("bind({p})"));
        self.stage.fetch_add(1, SeqCst);
        Ok(())
    }
    fn on_release_udp(&self, p: u16) {
        self.events.lock().unwrap().push(format!("release({p})"));
    }
}

struct PauseRx(Arc<Recorder>);
impl PacketDevice for PauseRx {
    fn receives_arp(&self) -> bool {
        false
    }
    fn mtu(&self) -> u16 {
        1500
    }
    fn mac_addr(&self) -> MacAddr {
        MA
    }
    fn offloads(&self) -> OffloadCaps {
        OffloadCaps::default()
    }
    fn rx_burst(&mut self, _: &mut Vec<RxPacket>, _: usize) -> usize {
        // Widen the window after reap_closed but before the next command batch.
        if self.0.stage.compare_exchange(1, 2, SeqCst, SeqCst).is_ok() {
            std::thread::sleep(Duration::from_millis(100))
        }
        0
    }
    fn tx_burst(&mut self, _: &mut Vec<TxPacket>) -> usize {
        0
    }
}

#[test]
fn rebind_releases_the_previous_flow_before_installing_the_next() {
    let hook = Arc::new(Recorder::default());
    let worker = DpdkWorker::spawn(
        "test-rebind".to_owned(),
        PauseRx(hook.clone()),
        NetConfig::new(A, 24, A),
        hook.clone(),
        PollMode::BusyPoll,
        None,
    )
    .unwrap();
    let handle = worker.handle();
    let first = handle.bind_udp(Some(42001)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while hook.stage.load(SeqCst) < 2 {
        assert!(Instant::now() < deadline);
        std::thread::yield_now()
    }
    drop(first);
    let _second = handle.bind_udp(Some(42001)).unwrap();
    let _marker = handle.bind_udp(Some(42002)).unwrap();
    let events = hook.events.lock().unwrap().clone();
    worker.shutdown();
    assert_eq!(
        events,
        [
            "bind(42001)",
            "release(42001)",
            "bind(42001)",
            "bind(42002)"
        ]
    );
}

fn sim_worker() -> DpdkWorker {
    let sim = SimNetwork::new(LinkProfile::default());
    DpdkWorker::spawn(
        "sim".into(),
        sim.attach_port(MA, Arc::new(AtomicWaker::new())),
        NetConfig::new(A, 24, A),
        Arc::new(NoopFlowHook),
        PollMode::default(),
        None,
    )
    .unwrap()
}

#[test]
fn worker_shutdown_stops_accepting_transmits() {
    let worker = sim_worker();
    let socket = worker.handle().bind_udp(None).unwrap();
    worker.shutdown();
    let sent = socket.try_send(&pkt(B));
    assert!(
        sent.is_err(),
        "after worker.shutdown(), try_send = {sent:?}"
    );
}

#[tokio::test]
async fn explicit_local_address_is_respected_or_rejected() {
    let worker = sim_worker();
    let factory = HybridH3SocketFactory::new(worker.handle(), vec!["10.0.0.0/24".parse().unwrap()]);
    let requested = Ipv4Addr::LOCALHOST;
    for result in [
        factory.bind_exclusive(requested.into(), (B, 443).into()),
        factory.bind_shared(requested.into()),
    ] {
        assert_eq!(result.unwrap_err().kind(), ErrorKind::AddrNotAvailable);
    }
}

#[test]
fn simulated_tx_checksum_offload_delivers_the_same_udp_payload() {
    for hw in [false, true] {
        let mut caps = OffloadCaps::default();
        caps.tx_ipv4_cksum = hw;
        caps.tx_udp_cksum = hw;
        let net = SimNetwork::new(LinkProfile::default().with_offloads(caps));
        let mut cfg = NetConfig::new(A, 24, A);
        cfg.static_neighbors.push((B, MB));
        let mut a = NetStack::new(net.attach_port(MA, Arc::new(AtomicWaker::new())), cfg).unwrap();
        let mut b = NetStack::new(
            net.attach_port(MB, Arc::new(AtomicWaker::new())),
            NetConfig::new(B, 24, A),
        )
        .unwrap();
        let tx = a.bind_udp(None).unwrap();
        let _rx = b.bind_udp(Some(4433)).unwrap();
        tx.try_send(&pkt(B)).unwrap();
        a.poll_once(0);
        let stats = b.poll_once(1);
        assert_eq!(stats.udp_rx_delivered, 1, "offloads={hw}: {stats:?}");
    }
}

#[test]
fn kernel_fallback_uses_the_available_quinn_runtime_or_returns_an_error() {
    let worker = sim_worker();
    let factory = HybridH3SocketFactory::new(worker.handle(), vec![]);
    let fallback = factory.bind_exclusive(
        Ipv4Addr::UNSPECIFIED.into(),
        (Ipv4Addr::LOCALHOST, 443).into(),
    );
    if quinn::default_runtime().is_some() {
        fallback.unwrap();
    } else {
        assert_eq!(fallback.unwrap_err().kind(), ErrorKind::Unsupported);
    }
}

#[test]
fn isolated_udp_requires_the_actual_next_hop_before_transmitting() {
    let gateway = Ipv4Addr::new(10, 0, 0, 254);
    let remote = Ipv4Addr::new(10, 1, 0, 1);
    let mut stack = NetStack::new(PauseRx(Arc::default()), NetConfig::new(A, 24, gateway)).unwrap();
    let socket = stack.bind_udp(None).unwrap();
    assert_eq!(
        socket.try_send(&pkt(B)).unwrap_err().kind(),
        ErrorKind::HostUnreachable
    );
    stack.insert_static_neighbor(B, MB);
    socket.try_send(&pkt(B)).unwrap();
    assert_eq!(
        socket.try_send(&pkt(remote)).unwrap_err().kind(),
        ErrorKind::HostUnreachable
    );
    stack.insert_static_neighbor(gateway, MA);
    socket.try_send(&pkt(remote)).unwrap();
}

#[test]
fn shutting_down_the_table_wakes_pending_readers_and_writers() {
    use std::io::IoSliceMut;
    use std::task::Poll;

    let (table, socket) = small();
    let count = Arc::new(Count::default());
    let waker = Waker::from(count.clone());
    let mut cx = Context::from_waker(&waker);
    for _ in 0..4 {
        socket.try_send(&pkt(B)).unwrap();
    }
    let mut poller = socket.clone().create_io_poller();
    assert!(poller.as_mut().poll_writable(&mut cx).is_pending());
    let mut buf = [0; 100];
    let mut bufs = [IoSliceMut::new(&mut buf)];
    let mut meta = [quinn::udp::RecvMeta::default()];
    assert!(socket.poll_recv(&mut cx, &mut bufs, &mut meta).is_pending());
    drop(table);
    assert_eq!(count.0.load(SeqCst), 2);
    assert!(
        matches!(poller.as_mut().poll_writable(&mut cx), Poll::Ready(Err(e)) if e.kind() == ErrorKind::BrokenPipe)
    );
    assert!(
        matches!(socket.poll_recv(&mut cx, &mut bufs, &mut meta), Poll::Ready(Err(e)) if e.kind() == ErrorKind::BrokenPipe)
    );
}
