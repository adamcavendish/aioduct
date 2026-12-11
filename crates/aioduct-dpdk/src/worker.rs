use std::collections::HashSet;
use std::hint;
use std::io;
use std::mem;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::task::{Wake, Waker};
use std::thread::{self, JoinHandle, Thread};
use std::time::{Duration, Instant};

use aioduct_dpdk_net::{DpdkUdpSocket, MacAddr, NetConfig, NetStack, PacketDevice, UdpPortEvent};
use atomic_waker::AtomicWaker;
use parking_lot::Mutex;

use crate::error::DpdkError;
use crate::pmd::{ThreadRegistrationGuard, pin_current_thread};

/// Hook notified synchronously when a UDP port is bound or asynchronously when released.
///
/// Used in [`crate::PortOwnershipMode::SharedBifurcated`] to install exact `rte_flow` ingress
/// rules before a socket sends its first packet, and destroy them when the socket drops.
pub trait FlowHook: Send + Sync + 'static {
    /// Called immediately after a local UDP `port` is bound on the worker.
    fn on_bind_udp(&self, port: u16) -> Result<(), DpdkError>;

    /// Called when a local UDP `port` is reclaimed after its socket drops or on worker shutdown.
    fn on_release_udp(&self, port: u16);
}

/// No-op [`FlowHook`] for simulated or single-queue dedicated devices.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopFlowHook;

impl FlowHook for NoopFlowHook {
    fn on_bind_udp(&self, _port: u16) -> Result<(), DpdkError> {
        Ok(())
    }

    fn on_release_udp(&self, _port: u16) {}
}

/// Worker polling strategy controlling CPU utilization vs tail latency.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PollMode {
    /// Tight non-blocking poll loop for maximum throughput and minimal tail latency.
    BusyPoll,
    /// Poll continuously while traffic flows; briefly park on idle ticks with instant wakeups.
    Adaptive {
        /// Consecutive idle poll iterations before parking.
        idle_spins: u32,
        /// Maximum park duration before re-checking NIC RX and timers.
        idle_sleep: Duration,
    },
}

impl Default for PollMode {
    fn default() -> Self {
        Self::Adaptive {
            idle_spins: 256,
            idle_sleep: Duration::from_micros(50),
        }
    }
}

enum WorkerCommand {
    BindUdp {
        port: Option<u16>,
        claimed: Arc<AtomicBool>,
        reply: SyncSender<Result<DpdkUdpSocket, DpdkError>>,
    },
    InsertNeighbor {
        ip: Ipv4Addr,
        mac: MacAddr,
    },
}

struct WorkerShared {
    local_ip: Ipv4Addr,
    commands: Mutex<Vec<WorkerCommand>>,
    has_commands: AtomicBool,
    waker: Arc<AtomicWaker>,
    stop: AtomicBool,
    stopped: AtomicBool,
}

struct ThreadParkWaker(Thread);

impl Wake for ThreadParkWaker {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.unpark();
    }
}

/// Cloneable thread-safe control handle for binding [`DpdkUdpSocket`]s on a worker.
#[derive(Clone)]
pub struct UdpBinder {
    shared: Arc<WorkerShared>,
}

enum BindMode {
    Normal,
    Exclusive,
}

impl UdpBinder {
    /// Return the worker's local DPDK IPv4 address.
    #[must_use]
    pub fn local_ip(&self) -> Ipv4Addr {
        self.shared.local_ip
    }

    /// Bind a local UDP socket (`Some(port)` for fixed port, `None` for ephemeral port).
    ///
    /// Executes synchronously on the worker thread so [`crate::PortOwnershipMode::SharedBifurcated`]
    /// `rte_flow` ingress rules are installed before the returned socket transmits its first packet.
    pub fn bind_udp(&self, port: Option<u16>) -> io::Result<DpdkUdpSocket> {
        self.bind(port, BindMode::Normal, Duration::from_secs(5))
    }

    pub(crate) fn bind_exclusive(&self) -> io::Result<DpdkUdpSocket> {
        self.bind(None, BindMode::Exclusive, Duration::from_secs(5))
    }

    fn bind(
        &self,
        port: Option<u16>,
        mode: BindMode,
        timeout: Duration,
    ) -> io::Result<DpdkUdpSocket> {
        if self.shared.stopped.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                DpdkError::WorkerStopped,
            ));
        }
        let (tx, rx) = mpsc::sync_channel(1);
        let claimed = Arc::new(AtomicBool::new(false));
        {
            let mut guard = self.shared.commands.lock();
            if self.shared.stop.load(Ordering::Acquire) {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    DpdkError::WorkerStopped,
                ));
            }
            guard.push(WorkerCommand::BindUdp {
                port,
                claimed: Arc::clone(&claimed),
                reply: tx,
            });
            self.shared.has_commands.store(true, Ordering::Release);
        }
        self.shared.waker.wake();
        match rx.recv_timeout(timeout) {
            Ok(Ok(socket)) => Ok(socket),
            Ok(Err(err)) => Err(io::Error::other(err)),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                DpdkError::WorkerStopped,
            )),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // Revoke queued work. If the worker already started, the
                // exclusive factory must keep its disposal receipt until
                // the hook returns and any late socket has been dropped.
                if claimed.swap(true, Ordering::AcqRel) && matches!(mode, BindMode::Exclusive) {
                    drop(rx.recv());
                }
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out waiting for DPDK worker to bind UDP socket",
                ))
            }
        }
    }

    /// Queue a static ARP neighbor update. To guarantee it is visible for
    /// the first send, enqueue it before binding the socket on this worker.
    pub fn insert_static_neighbor(&self, ip: Ipv4Addr, mac: MacAddr) {
        if self.shared.stopped.load(Ordering::Acquire) {
            return;
        }
        {
            let mut guard = self.shared.commands.lock();
            guard.push(WorkerCommand::InsertNeighbor { ip, mac });
            self.shared.has_commands.store(true, Ordering::Release);
        }
        self.shared.waker.wake();
    }
}

/// Dedicated OS thread driving one [`NetStack`] and its [`PacketDevice`] queue.
pub struct DpdkUdpWorker {
    binder: UdpBinder,
    join: Option<JoinHandle<()>>,
}

impl DpdkUdpWorker {
    /// Spawn a dedicated worker thread owning `device` and `net_config`.
    ///
    /// If `pin_core` is `Some(cpu)` on Linux, the worker thread pins itself to
    /// that logical CPU via `sched_setaffinity`.
    pub fn spawn<D>(
        name: String,
        device: D,
        net_config: NetConfig,
        flow_hook: Arc<dyn FlowHook>,
        poll_mode: PollMode,
        pin_core: Option<usize>,
    ) -> Result<Self, DpdkError>
    where
        D: PacketDevice + Send + 'static,
    {
        let local_ip = net_config.local_ip;
        let stack = NetStack::new(device, net_config)?;
        let shared = Arc::new(WorkerShared {
            local_ip,
            commands: Mutex::new(Vec::new()),
            has_commands: AtomicBool::new(false),
            waker: stack.driver_waker(),
            stop: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
        });

        let binder = UdpBinder {
            shared: Arc::clone(&shared),
        };

        let shared_bg = Arc::clone(&shared);
        let join = thread::Builder::new().name(name).spawn(move || {
            if let Some(cpu) = pin_core {
                pin_current_thread(cpu);
            }
            let _dpdk_thread = ThreadRegistrationGuard::register(stack.device());
            run_worker_loop(stack, flow_hook, poll_mode, &shared_bg);
            shared_bg.stopped.store(true, Ordering::Release);
        })?;

        Ok(Self {
            binder,
            join: Some(join),
        })
    }

    /// Return a cloneable [`UdpBinder`] targeting this worker.
    #[must_use]
    pub fn binder(&self) -> UdpBinder {
        self.binder.clone()
    }

    /// Signal the worker thread to stop and wait for clean shutdown.
    pub fn shutdown(mut self) {
        self.stop_and_join();
    }

    fn stop_and_join(&mut self) {
        self.binder.shared.stop.store(true, Ordering::Release);
        self.binder.shared.commands.lock().clear();
        self.binder.shared.waker.wake();
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for DpdkUdpWorker {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

fn drain_released_events<D: PacketDevice>(
    stack: &mut NetStack<D>,
    events: &mut Vec<UdpPortEvent>,
    flow_hook: &Arc<dyn FlowHook>,
    installed: &mut HashSet<u16>,
) {
    if stack.has_port_events() {
        events.clear();
        stack.drain_port_events(events);
        for ev in events.iter() {
            if let UdpPortEvent::Released(port) = *ev
                && installed.remove(&port)
            {
                flow_hook.on_release_udp(port);
            }
        }
    }
}

fn run_worker_loop<D: PacketDevice>(
    mut stack: NetStack<D>,
    flow_hook: Arc<dyn FlowHook>,
    poll_mode: PollMode,
    shared: &WorkerShared,
) {
    let start = Instant::now();
    let mut now_ns = 0u64;
    let mut clock_ticks = 0u32;
    let mut idle_streak = 0u32;
    let mut events = Vec::with_capacity(16);
    let mut installed = HashSet::new();
    let mut pending_cmds = Vec::with_capacity(8);
    let park_waker = Waker::from(Arc::new(ThreadParkWaker(thread::current())));

    while !shared.stop.load(Ordering::Acquire) {
        // 1. Handle synchronous control commands (bind_udp / static neighbor).
        let mut had_cmd = false;
        if shared.has_commands.load(Ordering::Acquire) {
            let mut guard = shared.commands.lock();
            if !guard.is_empty() {
                mem::swap(&mut *guard, &mut pending_cmds);
            }
            shared.has_commands.store(false, Ordering::Release);
            drop(guard);
            had_cmd = !pending_cmds.is_empty();
            for cmd in pending_cmds.drain(..) {
                match cmd {
                    WorkerCommand::BindUdp {
                        port,
                        claimed,
                        reply,
                    } => {
                        if claimed.swap(true, Ordering::AcqRel) {
                            continue;
                        }
                        // bind_udp can itself reap a closed socket and reuse its port.
                        let bound = stack.bind_udp(port);
                        drain_released_events(&mut stack, &mut events, &flow_hook, &mut installed);
                        let res = bound.map_err(DpdkError::from).and_then(|sock| {
                            let bound_port = sock.bound_addr().port();
                            flow_hook.on_bind_udp(bound_port)?;
                            installed.insert(bound_port);
                            Ok(sock)
                        });
                        let _ = reply.send(res);
                    }
                    WorkerCommand::InsertNeighbor { ip, mac } => {
                        stack.insert_static_neighbor(ip, mac);
                    }
                }
            }
        }

        // 2. Drive packet engine RX -> protocol -> timers -> TX.
        if (clock_ticks & 63) == 0 {
            now_ns = start.elapsed().as_nanos() as u64;
        }
        clock_ticks = clock_ticks.wrapping_add(1);
        let stats = stack.poll_once(now_ns);

        // 3. Reap dropped UDP sockets and release shared-NIC `rte_flow` rules.
        drain_released_events(&mut stack, &mut events, &flow_hook, &mut installed);

        if had_cmd || stats.rx_frames > 0 || stats.tx_frames > 0 {
            idle_streak = 0;
        } else {
            now_ns = start.elapsed().as_nanos() as u64;
            match poll_mode {
                PollMode::BusyPoll => hint::spin_loop(),
                PollMode::Adaptive {
                    idle_spins,
                    idle_sleep,
                } => {
                    idle_streak = idle_streak.saturating_add(1);
                    if idle_streak >= idle_spins {
                        shared.waker.register(&park_waker);
                        if !shared.stop.load(Ordering::Acquire)
                            && !shared.has_commands.load(Ordering::Acquire)
                        {
                            // Final re-check after registering the park waker prevents lost
                            // wakeups from concurrent socket TX, drops, commands, or shutdown.
                            let recheck = stack.poll_once(now_ns);
                            drain_released_events(
                                &mut stack,
                                &mut events,
                                &flow_hook,
                                &mut installed,
                            );
                            if recheck.rx_frames == 0
                                && recheck.tx_frames == 0
                                && !shared.stop.load(Ordering::Acquire)
                                && !shared.has_commands.load(Ordering::Acquire)
                            {
                                thread::park_timeout(idle_sleep);
                            }
                        }
                        idle_streak = 0;
                    } else {
                        hint::spin_loop();
                    }
                }
            }
        }
    }

    // Reap closed sockets, drain release events, and release any still-active ports so
    // shared-NIC `rte_flow` rules never leak even if a socket outlives worker shutdown.
    let now_ns = start.elapsed().as_nanos() as u64;
    let _ = stack.poll_once(now_ns);
    drain_released_events(&mut stack, &mut events, &flow_hook, &mut installed);
    for port in installed {
        flow_hook.on_release_udp(port);
    }
}

#[cfg(test)]
mod tests {
    use aioduct_dpdk_net::{LinkProfile, SimNetwork};

    use super::*;

    #[derive(Default)]
    struct RecordingFlowHook {
        bound: Mutex<Vec<u16>>,
        released: Mutex<Vec<u16>>,
    }

    impl FlowHook for RecordingFlowHook {
        fn on_bind_udp(&self, port: u16) -> Result<(), DpdkError> {
            self.bound.lock().push(port);
            Ok(())
        }

        fn on_release_udp(&self, port: u16) {
            self.released.lock().push(port);
        }
    }

    #[test]
    fn exclusive_timeout_revokes_queued_binds_and_waits_for_a_running_hook() {
        struct DelayedHook {
            started: mpsc::Sender<u16>,
            resume: Mutex<mpsc::Receiver<()>>,
            released: mpsc::Sender<u16>,
        }

        impl FlowHook for DelayedHook {
            fn on_bind_udp(&self, port: u16) -> Result<(), DpdkError> {
                self.started.send(port).unwrap();
                if port == 42000 {
                    self.resume
                        .lock()
                        .recv_timeout(Duration::from_secs(3))
                        .unwrap();
                }
                Ok(())
            }

            fn on_release_udp(&self, port: u16) {
                self.released.send(port).unwrap();
            }
        }

        let (started, starts) = mpsc::channel();
        let (resume, wait) = mpsc::channel();
        let (released, releases) = mpsc::channel();
        let net = SimNetwork::new(LinkProfile::default());
        let worker = DpdkUdpWorker::spawn(
            "test-exclusive-timeout".into(),
            net.attach_port(MacAddr::ZERO, Arc::new(AtomicWaker::new())),
            NetConfig::new(Ipv4Addr::LOCALHOST, 8, Ipv4Addr::LOCALHOST),
            Arc::new(DelayedHook {
                started,
                resume: Mutex::new(wait),
                released,
            }),
            PollMode::default(),
            None,
        )
        .unwrap();
        let binder = worker.binder();
        let (done, completed) = mpsc::channel();
        thread::scope(|scope| {
            scope.spawn(|| {
                let result =
                    binder.bind(Some(42000), BindMode::Exclusive, Duration::from_millis(200));
                done.send(result.unwrap_err().kind()).unwrap();
            });
            assert_eq!(starts.recv_timeout(Duration::from_secs(1)).unwrap(), 42000);
            let queued = binder.bind(Some(42001), BindMode::Exclusive, Duration::ZERO);
            assert_eq!(queued.unwrap_err().kind(), io::ErrorKind::TimedOut);
            assert!(matches!(
                completed.recv_timeout(Duration::from_millis(300)),
                Err(mpsc::RecvTimeoutError::Timeout)
            ));
            resume.send(()).unwrap();
            assert_eq!(
                completed.recv_timeout(Duration::from_secs(1)).unwrap(),
                io::ErrorKind::TimedOut
            );
        });
        let _marker = binder.bind_udp(Some(42002)).unwrap();
        worker.shutdown();
        assert_eq!(starts.into_iter().collect::<Vec<_>>(), [42002]);
        assert_eq!(releases.into_iter().collect::<Vec<_>>(), [42000, 42002]);
    }

    #[test]
    fn adaptive_worker_wakes_immediately_on_commands_and_shutdown() {
        let net = SimNetwork::new(LinkProfile::default());
        let dev = net.attach_port(
            MacAddr::new([0x02, 0x10, 0x00, 0x00, 0x00, 0x01]),
            Arc::new(AtomicWaker::new()),
        );
        let worker = DpdkUdpWorker::spawn(
            "test-adaptive-wake".to_owned(),
            dev,
            NetConfig::new(Ipv4Addr::new(10, 0, 0, 1), 24, Ipv4Addr::new(10, 0, 0, 1)),
            Arc::new(NoopFlowHook),
            PollMode::Adaptive {
                idle_spins: 1,
                idle_sleep: Duration::from_secs(5),
            },
            None,
        )
        .unwrap();

        // Allow worker to enter park_timeout(5s).
        thread::sleep(Duration::from_millis(15));

        let t0 = Instant::now();
        let sock = worker.binder().bind_udp(Some(42000)).unwrap();
        drop(sock);
        worker.shutdown();
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "adaptive worker failed to wake promptly from park_timeout: {:?}",
            t0.elapsed()
        );
    }

    #[test]
    fn worker_shutdown_releases_active_flows_even_if_socket_outlives_worker() {
        let net = SimNetwork::new(LinkProfile::default());
        let dev = net.attach_port(
            MacAddr::new([0x02, 0x10, 0x00, 0x00, 0x00, 0x02]),
            Arc::new(AtomicWaker::new()),
        );
        let hook = Arc::new(RecordingFlowHook::default());
        let worker = DpdkUdpWorker::spawn(
            "test-flow-cleanup".to_owned(),
            dev,
            NetConfig::new(Ipv4Addr::new(10, 0, 0, 2), 24, Ipv4Addr::new(10, 0, 0, 1)),
            Arc::clone(&hook) as Arc<dyn FlowHook>,
            PollMode::default(),
            None,
        )
        .unwrap();

        let dropped_sock = worker.binder().bind_udp(Some(43001)).unwrap();
        let held_sock = worker.binder().bind_udp(Some(43002)).unwrap();
        drop(dropped_sock);

        worker.shutdown();
        // Keep held_sock alive until after shutdown completes.
        assert_eq!(held_sock.bound_addr().port(), 43002);
        drop(held_sock);

        let mut bound = hook.bound.lock().clone();
        let mut released = hook.released.lock().clone();
        bound.sort_unstable();
        released.sort_unstable();
        assert_eq!(bound, vec![43001, 43002]);
        assert_eq!(released, vec![43001, 43002]);
    }
}
