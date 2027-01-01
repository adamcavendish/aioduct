use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::hint;
use std::io;
use std::mem;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, JoinHandle, Thread};
use std::time::{Duration, Instant};

use aioduct::TransportLifetime;
use aioduct_dpdk_net::{
    DpdkTcpConnect, DpdkTcpListener, DpdkUdpSocket, MacAddr, NetConfig, NetStack, PacketDevice,
    TcpPortEvent, TcpState, TcpTuple, TcpWorkerStats, UdpPortEvent,
};
use atomic_waker::AtomicWaker;
use parking_lot::Mutex;

use crate::error::AioductDpdkError;
use crate::pmd::{ThreadRegistrationGuard, pin_current_thread};

/// Maximum retained per-connection flow-release errors awaiting a late [`TransportLifetime`] handoff.
const MAX_RETAINED_RELEASE_ERRORS: usize = 64;

/// Hook notified synchronously when UDP/TCP ports or connections are bound or released.
///
/// Used in [`crate::PortOwnershipMode::SharedBifurcated`] to install exact `rte_flow` ingress
/// rules before a socket sends its first packet and destroy them on teardown, and in
/// multi-queue [`crate::PortOwnershipMode::DedicatedVf`] deployments to steer RSS misses.
pub trait FlowHook: Send + Sync + 'static {
    /// Called immediately after a local UDP `port` is bound on the worker.
    fn on_bind_udp(&self, port: u16) -> Result<(), AioductDpdkError>;

    /// Called when a local UDP `port` is reclaimed after its socket drops or on worker shutdown.
    fn on_release_udp(&self, port: u16);

    /// Called immediately after a passive TCP listener `port` is bound on the worker.
    fn on_bind_tcp_listener(&self, _port: u16) -> Result<(), AioductDpdkError> {
        Ok(())
    }

    /// Called when a passive TCP listener `port` is dropped or reclaimed on worker shutdown.
    fn on_release_tcp_listener(&self, _port: u16) {}

    /// Called when a TCP 4-tuple connection is registered (before initial SYN TX on active dial).
    fn on_bind_tcp_conn(&self, _tuple: TcpTuple) -> Result<(), AioductDpdkError> {
        Ok(())
    }

    /// Called when a TCP 4-tuple connection leaves active state; errors propagate into
    /// [`TransportLifetime::finish`] so pool disposal receipts remain honest.
    fn on_release_tcp_conn(&self, _tuple: TcpTuple) -> Result<(), AioductDpdkError> {
        Ok(())
    }
}

impl<T: FlowHook + ?Sized> FlowHook for Arc<T> {
    fn on_bind_udp(&self, port: u16) -> Result<(), AioductDpdkError> {
        (**self).on_bind_udp(port)
    }

    fn on_release_udp(&self, port: u16) {
        (**self).on_release_udp(port);
    }

    fn on_bind_tcp_listener(&self, port: u16) -> Result<(), AioductDpdkError> {
        (**self).on_bind_tcp_listener(port)
    }

    fn on_release_tcp_listener(&self, port: u16) {
        (**self).on_release_tcp_listener(port);
    }

    fn on_bind_tcp_conn(&self, tuple: TcpTuple) -> Result<(), AioductDpdkError> {
        (**self).on_bind_tcp_conn(tuple)
    }

    fn on_release_tcp_conn(&self, tuple: TcpTuple) -> Result<(), AioductDpdkError> {
        (**self).on_release_tcp_conn(tuple)
    }
}

/// No-op [`FlowHook`] for simulated or single-queue dedicated devices.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopFlowHook;

impl FlowHook for NoopFlowHook {
    fn on_bind_udp(&self, _port: u16) -> Result<(), AioductDpdkError> {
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
    /// Poll continuously while traffic flows; briefly park on idle ticks with instant wakeups
    /// bounded by the earliest armed TCP timer deadline.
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

fn finish_with_retained_error(
    errors: &mut HashMap<TcpConnId, io::Error>,
    id: TcpConnId,
    lifetime: TransportLifetime,
) {
    let res = match errors.remove(&id) {
        Some(err) => Err(err),
        None => Ok(()),
    };
    lifetime.finish(res);
}

/// Generation-tagged TCP 4-tuple identifying one connection incarnation on a worker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct TcpConnId {
    pub(crate) tuple: TcpTuple,
    pub(crate) conn_gen: u64,
}

struct AsyncConnectState {
    result: Option<Result<(DpdkTcpConnect, TcpConnId), AioductDpdkError>>,
    waker: Option<Waker>,
    cancelled_lifetime: Option<TransportLifetime>,
    caller_dropped: bool,
}

impl AsyncConnectState {
    fn new() -> Self {
        Self {
            result: None,
            waker: None,
            cancelled_lifetime: None,
            caller_dropped: false,
        }
    }
}

struct AsyncConnectShared {
    claimed: AtomicBool,
    state: Mutex<AsyncConnectState>,
}

impl AsyncConnectShared {
    fn new() -> Self {
        Self {
            claimed: AtomicBool::new(false),
            state: Mutex::new(AsyncConnectState::new()),
        }
    }
}

/// Non-blocking reply future resolving to an initiated DPDK TCP connection and its [`TcpConnId`].
///
/// The caller retains ownership of its [`TransportLifetime`] while polling this future so it can
/// concurrently poll [`TransportLifetime::close_requested`] across the worker-queue hop. When
/// cancelling before completion, call [`Self::cancel_with_lifetime`] to revoke an unclaimed command
/// before any `SYN` or `rte_flow` install occurs, or hand the lifetime to the worker for
/// asynchronous teardown if the worker already claimed the command.
pub(crate) struct ConnectTcpReply {
    worker: WorkerHandle,
    shared: Arc<AsyncConnectShared>,
    settled: bool,
}

impl ConnectTcpReply {
    pub(crate) fn cancel_with_lifetime(&mut self, lifetime: TransportLifetime) {
        if self.settled {
            lifetime.finish(Ok(()));
            return;
        }
        self.settled = true;
        self.cancel_inner(Some(lifetime));
    }

    fn cancel_inner(&self, lifetime: Option<TransportLifetime>) {
        let was_claimed = self.shared.claimed.swap(true, Ordering::AcqRel);
        if !was_claimed {
            if let Some(lifetime) = lifetime {
                lifetime.finish(Ok(()));
            }
            return;
        }
        let completed = {
            let mut guard = self.shared.state.lock();
            if let Some(res) = guard.result.take() {
                Some(res)
            } else {
                guard.caller_dropped = true;
                guard.cancelled_lifetime = lifetime;
                return;
            }
        };
        if let Some(res) = completed {
            match res {
                Ok((conn, id)) => {
                    // Drop `conn` first so `app_dropped = true` before attaching the lifetime.
                    drop(conn);
                    if let Some(lifetime) = lifetime {
                        self.worker.attach_tcp_lifetime(id, lifetime);
                    }
                }
                Err(_) => {
                    if let Some(lifetime) = lifetime {
                        lifetime.finish(Ok(()));
                    }
                }
            }
        }
    }
}

impl Future for ConnectTcpReply {
    type Output = io::Result<(DpdkTcpConnect, TcpConnId)>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let ready = {
            let mut guard = self.shared.state.lock();
            if let Some(res) = guard.result.take() {
                Some(res)
            } else {
                guard.waker = Some(cx.waker().clone());
                None
            }
        };
        match ready {
            Some(Ok(ok)) => {
                self.settled = true;
                Poll::Ready(Ok(ok))
            }
            Some(Err(err)) => {
                self.settled = true;
                Poll::Ready(Err(err.into_io_error()))
            }
            None => Poll::Pending,
        }
    }
}

impl Drop for ConnectTcpReply {
    fn drop(&mut self) {
        if !self.settled {
            self.settled = true;
            self.cancel_inner(None);
        }
    }
}

enum WorkerCommand {
    BindUdp {
        port: Option<u16>,
        claimed: Arc<AtomicBool>,
        reply: SyncSender<Result<DpdkUdpSocket, AioductDpdkError>>,
    },
    ListenTcp {
        port: Option<u16>,
        claimed: Arc<AtomicBool>,
        reply: SyncSender<Result<DpdkTcpListener, AioductDpdkError>>,
    },
    ConnectTcp {
        remote: SocketAddrV4,
        local_port: Option<u16>,
        claimed: Arc<AtomicBool>,
        reply: SyncSender<Result<(DpdkTcpConnect, TcpConnId), AioductDpdkError>>,
    },
    ConnectTcpAsync {
        remote: SocketAddrV4,
        local_port: Option<u16>,
        shared: Arc<AsyncConnectShared>,
    },
    AttachTcpLifetime {
        id: TcpConnId,
        lifetime: TransportLifetime,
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
    tcp_stats: Mutex<TcpWorkerStats>,
    shutdown_release_errors: Mutex<HashMap<TcpConnId, io::Error>>,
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

/// Cloneable thread-safe control handle for binding UDP sockets, TCP listeners, and outbound
/// TCP connections on a single [`DpdkWorker`].
#[derive(Clone)]
pub struct WorkerHandle {
    shared: Arc<WorkerShared>,
}

enum BindMode {
    Normal,
    Exclusive,
}

enum SyncTimeoutPolicy {
    ReturnImmediately,
    WaitIfClaimed,
}

impl WorkerHandle {
    /// Return the worker's local DPDK IPv4 address.
    #[must_use]
    pub fn local_ip(&self) -> Ipv4Addr {
        self.shared.local_ip
    }

    /// Return `true` once the worker thread has finished shutting down.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.shared.stopped.load(Ordering::Acquire)
    }

    /// Return the most recently published aggregated TCP health and traffic snapshot for this
    /// worker without blocking the caller's executor.
    #[must_use]
    pub fn tcp_worker_stats(&self) -> TcpWorkerStats {
        *self.shared.tcp_stats.lock()
    }

    /// Bind a local UDP socket (`Some(port)` for fixed port, `None` for ephemeral port).
    ///
    /// Executes synchronously on the worker thread so [`crate::PortOwnershipMode::SharedBifurcated`]
    /// `rte_flow` ingress rules are installed before the returned socket transmits its first packet.
    pub fn bind_udp(&self, port: Option<u16>) -> io::Result<DpdkUdpSocket> {
        self.bind_udp_inner(port, BindMode::Normal, Duration::from_secs(5))
    }

    pub(crate) fn bind_udp_exclusive(&self) -> io::Result<DpdkUdpSocket> {
        self.bind_udp_inner(None, BindMode::Exclusive, Duration::from_secs(5))
    }

    fn send_sync_cmd<T>(
        &self,
        timeout: Duration,
        timeout_policy: SyncTimeoutPolicy,
        timeout_msg: &'static str,
        build: impl FnOnce(Arc<AtomicBool>, SyncSender<Result<T, AioductDpdkError>>) -> WorkerCommand,
    ) -> io::Result<T> {
        if self.shared.stopped.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                AioductDpdkError::WorkerStopped,
            ));
        }
        let (tx, rx) = mpsc::sync_channel(1);
        let claimed = Arc::new(AtomicBool::new(false));
        {
            let mut guard = self.shared.commands.lock();
            if self.shared.stop.load(Ordering::Acquire) {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    AioductDpdkError::WorkerStopped,
                ));
            }
            guard.push(build(Arc::clone(&claimed), tx));
            self.shared.has_commands.store(true, Ordering::Release);
        }
        self.shared.waker.wake();
        match rx.recv_timeout(timeout) {
            Ok(Ok(val)) => Ok(val),
            Ok(Err(err)) => Err(err.into_io_error()),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                AioductDpdkError::WorkerStopped,
            )),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // Revoke queued work. If the worker already started and the caller needs
                // completion before releasing a disposal receipt, wait for the worker reply.
                if claimed.swap(true, Ordering::AcqRel)
                    && matches!(timeout_policy, SyncTimeoutPolicy::WaitIfClaimed)
                {
                    drop(rx.recv());
                }
                Err(io::Error::new(io::ErrorKind::TimedOut, timeout_msg))
            }
        }
    }

    fn bind_udp_inner(
        &self,
        port: Option<u16>,
        mode: BindMode,
        timeout: Duration,
    ) -> io::Result<DpdkUdpSocket> {
        let timeout_policy = match mode {
            BindMode::Normal => SyncTimeoutPolicy::ReturnImmediately,
            BindMode::Exclusive => SyncTimeoutPolicy::WaitIfClaimed,
        };
        self.send_sync_cmd(
            timeout,
            timeout_policy,
            "timed out waiting for DPDK worker to bind UDP socket",
            |claimed, reply| WorkerCommand::BindUdp {
                port,
                claimed,
                reply,
            },
        )
    }

    /// Bind a passive TCP listener (`Some(port)` for fixed port, `None` for ephemeral port).
    ///
    /// Installs any required `rte_flow` / steering rule synchronously on the worker before returning.
    pub fn listen_tcp(&self, port: Option<u16>) -> io::Result<DpdkTcpListener> {
        self.send_sync_cmd(
            Duration::from_secs(5),
            SyncTimeoutPolicy::ReturnImmediately,
            "timed out waiting for DPDK worker to bind TCP listener",
            |claimed, reply| WorkerCommand::ListenTcp {
                port,
                claimed,
                reply,
            },
        )
    }

    /// Initiate an active TCP connection to `remote`, installing its ingress `rte_flow` / steering
    /// rule before the initial `SYN` leaves the wire.
    pub fn connect_tcp(
        &self,
        remote: SocketAddrV4,
        local_port: Option<u16>,
    ) -> io::Result<DpdkTcpConnect> {
        self.send_sync_cmd(
            Duration::from_secs(5),
            SyncTimeoutPolicy::ReturnImmediately,
            "timed out waiting for DPDK worker to initiate TCP connection",
            |claimed, reply| WorkerCommand::ConnectTcp {
                remote,
                local_port,
                claimed,
                reply,
            },
        )
        .map(|(conn, _)| conn)
    }

    /// Non-blocking active TCP dial for async connectors (`tokio`, `smol`, `compio`), allowing
    /// callers to race [`TransportLifetime::close_requested`] across the worker-command handoff
    /// without blocking the caller's executor.
    pub(crate) fn connect_tcp_async(
        &self,
        remote: SocketAddrV4,
        local_port: Option<u16>,
    ) -> ConnectTcpReply {
        let connect = Arc::new(AsyncConnectShared::new());
        let stopped = {
            let mut guard = self.shared.commands.lock();
            if self.shared.stop.load(Ordering::Acquire)
                || self.shared.stopped.load(Ordering::Acquire)
            {
                true
            } else {
                guard.push(WorkerCommand::ConnectTcpAsync {
                    remote,
                    local_port,
                    shared: Arc::clone(&connect),
                });
                self.shared.has_commands.store(true, Ordering::Release);
                false
            }
        };
        if stopped {
            connect.claimed.store(true, Ordering::Release);
            connect.state.lock().result = Some(Err(AioductDpdkError::WorkerStopped));
        } else {
            self.shared.waker.wake();
        }
        ConnectTcpReply {
            worker: self.clone(),
            shared: connect,
            settled: false,
        }
    }

    /// Hand a [`TransportLifetime`] to the worker so disposal is confirmed only after the TCP
    /// connection closes (or enters compact `TIME_WAIT`) and its `rte_flow` rule is removed.
    pub(crate) fn attach_tcp_lifetime(&self, id: TcpConnId, lifetime: TransportLifetime) {
        let unqueued = {
            let mut guard = self.shared.commands.lock();
            if self.shared.stopped.load(Ordering::Acquire) {
                Some(lifetime)
            } else {
                // Even if `stop` is already set, enqueue so the worker thread's shutdown sequence
                // binds this lifetime to `release_all()` before setting `stopped = true`.
                guard.push(WorkerCommand::AttachTcpLifetime { id, lifetime });
                self.shared.has_commands.store(true, Ordering::Release);
                None
            }
        };
        let Some(lifetime) = unqueued else {
            self.shared.waker.wake();
            return;
        };
        finish_with_retained_error(
            &mut self.shared.shutdown_release_errors.lock(),
            id,
            lifetime,
        );
    }

    /// Queue a static ARP neighbor update. To guarantee it is visible for
    /// the first send, enqueue it before binding or dialing on this worker.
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

/// Dedicated OS thread driving one [`NetStack`] and its [`PacketDevice`] queue for both UDP and TCP.
///
/// A single queue serves both protocols concurrently; on multi-queue NICs callers may also isolate
/// UDP and TCP onto separate workers simply by binding UDP sockets on one worker and TCP on another.
pub struct DpdkWorker {
    handle: WorkerHandle,
    join: Option<JoinHandle<()>>,
}

impl DpdkWorker {
    /// Spawn a dedicated worker thread owning `device` and `net_config`.
    ///
    /// If `pin_core` is `Some(cpu)` on Linux, the worker thread pins itself to
    /// that logical CPU via `sched_setaffinity`.
    pub fn spawn<D>(
        name: String,
        device: D,
        net_config: NetConfig,
        flow_hook: Box<dyn FlowHook>,
        poll_mode: PollMode,
        pin_core: Option<usize>,
    ) -> Result<Self, AioductDpdkError>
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
            tcp_stats: Mutex::new(TcpWorkerStats::default()),
            shutdown_release_errors: Mutex::new(HashMap::new()),
        });

        let handle = WorkerHandle {
            shared: Arc::clone(&shared),
        };

        let join = thread::Builder::new().name(name).spawn(move || {
            if let Some(cpu) = pin_core {
                pin_current_thread(cpu);
            }
            let _dpdk_thread = ThreadRegistrationGuard::register(stack.device());
            run_worker_loop(stack, flow_hook, poll_mode, &shared);
        })?;

        Ok(Self {
            handle,
            join: Some(join),
        })
    }

    /// Return a cloneable [`WorkerHandle`] targeting this worker.
    #[must_use]
    pub fn handle(&self) -> WorkerHandle {
        self.handle.clone()
    }

    /// Signal the worker thread to stop and wait for clean shutdown.
    pub fn shutdown(mut self) {
        self.stop_and_join();
    }

    fn stop_and_join(&mut self) {
        self.handle.shared.stop.store(true, Ordering::Release);
        self.handle.shared.waker.wake();
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for DpdkWorker {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

struct FlowTracker {
    udp_events: Vec<UdpPortEvent>,
    tcp_events: Vec<TcpPortEvent>,
    installed_udp: HashSet<u16>,
    installed_tcp_listeners: HashSet<u16>,
    installed_tcp_conns: HashSet<TcpTuple>,
    active_tcp_gens: HashMap<TcpTuple, u64>,
    tcp_lifetimes: HashMap<TcpConnId, TransportLifetime>,
    recent_release_errors: HashMap<TcpConnId, io::Error>,
    next_tcp_gen: u64,
}

impl FlowTracker {
    fn new() -> Self {
        Self {
            udp_events: Vec::with_capacity(16),
            tcp_events: Vec::with_capacity(16),
            installed_udp: HashSet::new(),
            installed_tcp_listeners: HashSet::new(),
            installed_tcp_conns: HashSet::new(),
            active_tcp_gens: HashMap::new(),
            tcp_lifetimes: HashMap::new(),
            recent_release_errors: HashMap::new(),
            next_tcp_gen: 1,
        }
    }

    fn alloc_gen(&mut self) -> u64 {
        let conn_gen = self.next_tcp_gen;
        self.next_tcp_gen = self.next_tcp_gen.wrapping_add(1).max(1);
        conn_gen
    }

    /// Install a passive 4-tuple ingress flow *before* `SYN-ACK` is enqueued on the wire.
    ///
    /// Returns `false` if flow installation fails so `NetStack` drops the `SYN-ACK` and aborts
    /// the passive TCB cleanly instead of accepting an unsteered connection.
    fn bind_passive_tcp_conn(&mut self, tuple: TcpTuple, flow_hook: &dyn FlowHook) -> bool {
        if self.installed_tcp_conns.contains(&tuple) {
            return true;
        }
        if flow_hook.on_bind_tcp_conn(tuple).is_err() {
            return false;
        }
        self.installed_tcp_conns.insert(tuple);
        if !self.active_tcp_gens.contains_key(&tuple) {
            let conn_gen = self.alloc_gen();
            self.active_tcp_gens.insert(tuple, conn_gen);
        }
        true
    }

    /// Process a single [`TcpPortEvent`], returning `false` only when a passive `ConnectionBound`
    /// flow install fails and its `SYN-ACK` must be suppressed.
    fn handle_tcp_event(
        &mut self,
        ev: TcpPortEvent,
        flow_hook: &dyn FlowHook,
        skip_tcp_conn_bind: Option<TcpTuple>,
    ) -> bool {
        match ev {
            TcpPortEvent::ListenerBound(_) => true,
            TcpPortEvent::ListenerReleased(port) => {
                if self.installed_tcp_listeners.remove(&port) {
                    flow_hook.on_release_tcp_listener(port);
                }
                true
            }
            TcpPortEvent::ConnectionBound { local_port, remote } => {
                let tuple = TcpTuple { local_port, remote };
                if skip_tcp_conn_bind == Some(tuple) {
                    return true;
                }
                self.bind_passive_tcp_conn(tuple, flow_hook)
            }
            TcpPortEvent::ConnectionReleased { local_port, remote } => {
                let tuple = TcpTuple { local_port, remote };
                let conn_gen = self.active_tcp_gens.remove(&tuple);
                let release_res = if self.installed_tcp_conns.remove(&tuple) {
                    flow_hook
                        .on_release_tcp_conn(tuple)
                        .map_err(AioductDpdkError::into_io_error)
                } else {
                    Ok(())
                };
                if let Some(conn_gen) = conn_gen {
                    let id = TcpConnId { tuple, conn_gen };
                    if let Some(lifetime) = self.tcp_lifetimes.remove(&id) {
                        lifetime.finish(release_res);
                    } else if let Err(err) = release_res {
                        if self.recent_release_errors.len() >= MAX_RETAINED_RELEASE_ERRORS {
                            self.recent_release_errors.clear();
                        }
                        self.recent_release_errors.insert(id, err);
                    }
                }
                true
            }
            _ => true,
        }
    }

    fn drain_events<D: PacketDevice>(
        &mut self,
        stack: &mut NetStack<D>,
        flow_hook: &dyn FlowHook,
        skip_tcp_conn_bind: Option<TcpTuple>,
    ) {
        if stack.has_port_events() {
            self.udp_events.clear();
            stack.drain_port_events(&mut self.udp_events);
            for ev in &self.udp_events {
                if let UdpPortEvent::Released(port) = *ev
                    && self.installed_udp.remove(&port)
                {
                    flow_hook.on_release_udp(port);
                }
            }
        }

        if stack.has_tcp_events() {
            let mut tcp_events = mem::take(&mut self.tcp_events);
            tcp_events.clear();
            stack.drain_tcp_events(&mut tcp_events);
            for ev in tcp_events.drain(..) {
                let _ = self.handle_tcp_event(ev, flow_hook, skip_tcp_conn_bind);
            }
            self.tcp_events = tcp_events;
        }
    }

    fn attach_tcp_lifetime<D: PacketDevice>(
        &mut self,
        stack: &NetStack<D>,
        id: TcpConnId,
        lifetime: TransportLifetime,
    ) {
        let still_active = self.active_tcp_gens.get(&id.tuple) == Some(&id.conn_gen)
            && (self.installed_tcp_conns.contains(&id.tuple)
                || matches!(
                    stack.tcp_state(id.tuple),
                    Some(state) if state != TcpState::Closed && state != TcpState::TimeWait
                ));
        if still_active {
            self.tcp_lifetimes.insert(id, lifetime);
        } else {
            finish_with_retained_error(&mut self.recent_release_errors, id, lifetime);
        }
    }

    fn release_all(
        &mut self,
        flow_hook: &dyn FlowHook,
        shutdown_errors: &Mutex<HashMap<TcpConnId, io::Error>>,
    ) {
        for port in self.installed_udp.drain() {
            flow_hook.on_release_udp(port);
        }
        for port in self.installed_tcp_listeners.drain() {
            flow_hook.on_release_tcp_listener(port);
        }
        for tuple in self.installed_tcp_conns.drain() {
            let conn_gen = self.active_tcp_gens.remove(&tuple);
            let res = flow_hook
                .on_release_tcp_conn(tuple)
                .map_err(AioductDpdkError::into_io_error);
            if let Some(conn_gen) = conn_gen {
                let id = TcpConnId { tuple, conn_gen };
                if let Some(lifetime) = self.tcp_lifetimes.remove(&id) {
                    lifetime.finish(res);
                } else if let Err(err) = res {
                    let mut errs = shutdown_errors.lock();
                    if errs.len() >= MAX_RETAINED_RELEASE_ERRORS {
                        errs.clear();
                    }
                    errs.insert(id, err);
                }
            }
        }
        for (id, lifetime) in self.tcp_lifetimes.drain() {
            finish_with_retained_error(&mut self.recent_release_errors, id, lifetime);
        }
        if !self.recent_release_errors.is_empty() {
            let mut errs = shutdown_errors.lock();
            for (id, err) in self.recent_release_errors.drain() {
                if errs.len() < MAX_RETAINED_RELEASE_ERRORS {
                    errs.insert(id, err);
                }
            }
        }
        self.active_tcp_gens.clear();
    }
}

fn clamp_park_timeout<D: PacketDevice>(
    stack: &NetStack<D>,
    now_ns: u64,
    idle_sleep: Duration,
) -> Option<Duration> {
    match stack.next_tcp_timer_deadline_ns() {
        Some(dl) if dl <= now_ns => None,
        Some(dl) => Some(idle_sleep.min(Duration::from_nanos(dl - now_ns))),
        None => Some(idle_sleep),
    }
}

fn fail_stopped_command(cmd: WorkerCommand) {
    match cmd {
        WorkerCommand::ConnectTcpAsync { shared, .. } => {
            if !shared.claimed.swap(true, Ordering::AcqRel) {
                let mut guard = shared.state.lock();
                if guard.caller_dropped {
                    if let Some(lt) = guard.cancelled_lifetime.take() {
                        drop(guard);
                        lt.finish(Ok(()));
                    }
                } else {
                    guard.result = Some(Err(AioductDpdkError::WorkerStopped));
                    let waker = guard.waker.take();
                    drop(guard);
                    if let Some(waker) = waker {
                        waker.wake();
                    }
                }
            }
        }
        WorkerCommand::BindUdp { reply, .. } => {
            let _ = reply.send(Err(AioductDpdkError::WorkerStopped));
        }
        WorkerCommand::ListenTcp { reply, .. } => {
            let _ = reply.send(Err(AioductDpdkError::WorkerStopped));
        }
        WorkerCommand::ConnectTcp { reply, .. } => {
            let _ = reply.send(Err(AioductDpdkError::WorkerStopped));
        }
        WorkerCommand::AttachTcpLifetime { .. } | WorkerCommand::InsertNeighbor { .. } => {}
    }
}

fn execute_active_tcp_connect<D: PacketDevice>(
    stack: &mut NetStack<D>,
    tracker: &mut FlowTracker,
    flow_hook: &dyn FlowHook,
    remote: SocketAddrV4,
    local_port: Option<u16>,
) -> Result<(DpdkTcpConnect, TcpConnId), AioductDpdkError> {
    // Drain any already-queued release events before installing the new flow.
    tracker.drain_events(stack, flow_hook, None);
    let mut bound_tuple = None;
    let res = stack
        .connect_tcp_with_hook(remote, local_port, |tuple| {
            flow_hook.on_bind_tcp_conn(tuple)?;
            bound_tuple = Some(tuple);
            Ok::<(), AioductDpdkError>(())
        })
        .map_err(AioductDpdkError::from)
        .and_then(|inner| inner);
    tracker.drain_events(stack, flow_hook, bound_tuple);
    match res {
        Ok(conn) => {
            let tuple = bound_tuple.ok_or_else(|| {
                AioductDpdkError::InvalidConfig(
                    "active TCP connect future missing local address".to_owned(),
                )
            })?;
            let conn_gen = tracker.alloc_gen();
            tracker.installed_tcp_conns.insert(tuple);
            tracker.active_tcp_gens.insert(tuple, conn_gen);
            Ok((conn, TcpConnId { tuple, conn_gen }))
        }
        Err(err) => Err(err),
    }
}

fn run_worker_loop<D: PacketDevice>(
    mut stack: NetStack<D>,
    flow_hook: Box<dyn FlowHook>,
    poll_mode: PollMode,
    shared: &WorkerShared,
) {
    let hook = flow_hook.as_ref();
    let start = Instant::now();
    let mut now_ns = 0u64;
    let mut clock_ticks = 0u32;
    let mut idle_streak = 0u32;
    let mut tracker = FlowTracker::new();
    let mut pending_cmds = Vec::with_capacity(8);
    const TCP_STATS_PUBLISH_INTERVAL_NS: u64 = 10_000_000;
    let park_waker = Waker::from(Arc::new(ThreadParkWaker(thread::current())));
    let mut last_stats_publish_ns = 0u64;

    while !shared.stop.load(Ordering::Acquire) {
        // 1. Handle control commands (UDP bind, TCP listen/connect, lifetime, neighbor).
        let mut had_cmd = false;
        if shared.has_commands.load(Ordering::Acquire) {
            let mut guard = shared.commands.lock();
            if !guard.is_empty() {
                mem::swap(&mut *guard, &mut pending_cmds);
            }
            shared.has_commands.store(false, Ordering::Release);
            drop(guard);
            had_cmd = !pending_cmds.is_empty();
            if had_cmd {
                now_ns = start.elapsed().as_nanos() as u64;
            }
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
                        // `bind_udp` can itself reap a closed socket and reuse its port.
                        let bound = stack.bind_udp(port);
                        tracker.drain_events(&mut stack, hook, None);
                        let res = bound.map_err(AioductDpdkError::from).and_then(|sock| {
                            let bound_port = sock.bound_addr().port();
                            hook.on_bind_udp(bound_port)?;
                            tracker.installed_udp.insert(bound_port);
                            Ok(sock)
                        });
                        let _ = reply.send(res);
                    }
                    WorkerCommand::ListenTcp {
                        port,
                        claimed,
                        reply,
                    } => {
                        if claimed.swap(true, Ordering::AcqRel) {
                            continue;
                        }
                        let bound = stack.listen_tcp(port);
                        tracker.drain_events(&mut stack, hook, None);
                        let res = bound.map_err(AioductDpdkError::from).and_then(|listener| {
                            let bound_port = listener.local_addr().port();
                            hook.on_bind_tcp_listener(bound_port)?;
                            tracker.installed_tcp_listeners.insert(bound_port);
                            Ok(listener)
                        });
                        let _ = reply.send(res);
                    }
                    WorkerCommand::ConnectTcp {
                        remote,
                        local_port,
                        claimed,
                        reply,
                    } => {
                        if claimed.swap(true, Ordering::AcqRel) {
                            continue;
                        }
                        let res = execute_active_tcp_connect(
                            &mut stack,
                            &mut tracker,
                            hook,
                            remote,
                            local_port,
                        );
                        let _ = reply.send(res);
                    }
                    WorkerCommand::ConnectTcpAsync {
                        remote,
                        local_port,
                        shared: connect,
                    } => {
                        if connect.claimed.swap(true, Ordering::AcqRel) {
                            continue;
                        }
                        let res = execute_active_tcp_connect(
                            &mut stack,
                            &mut tracker,
                            hook,
                            remote,
                            local_port,
                        );
                        let mut guard = connect.state.lock();
                        if guard.caller_dropped {
                            let lifetime = guard.cancelled_lifetime.take();
                            drop(guard);
                            match res {
                                Ok((conn, id)) => {
                                    drop(conn);
                                    if let Some(lt) = lifetime {
                                        tracker.attach_tcp_lifetime(&stack, id, lt);
                                    }
                                }
                                Err(_) => {
                                    if let Some(lt) = lifetime {
                                        lt.finish(Ok(()));
                                    }
                                }
                            }
                        } else {
                            guard.result = Some(res);
                            let waker = guard.waker.take();
                            drop(guard);
                            if let Some(waker) = waker {
                                waker.wake();
                            }
                        }
                    }
                    WorkerCommand::AttachTcpLifetime { id, lifetime } => {
                        tracker.drain_events(&mut stack, hook, None);
                        tracker.attach_tcp_lifetime(&stack, id, lifetime);
                    }
                    WorkerCommand::InsertNeighbor { ip, mac } => {
                        stack.insert_static_neighbor(ip, mac);
                    }
                }
            }
        }

        // 2. Drive packet engine RX -> protocol -> timers -> TX, processing RX-phase TCP events
        //    in exact FIFO order before `SYN-ACK`s leave the wire.
        if (clock_ticks & 15) == 0 {
            now_ns = start.elapsed().as_nanos() as u64;
        }
        clock_ticks = clock_ticks.wrapping_add(1);
        let stats = stack
            .poll_once_with_tcp_event_hook(now_ns, |ev| tracker.handle_tcp_event(ev, hook, None));

        // 3. Reap dropped UDP/TCP resources, update `rte_flow`, and confirm pending lifetimes.
        tracker.drain_events(&mut stack, hook, None);

        if had_cmd || now_ns.saturating_sub(last_stats_publish_ns) >= TCP_STATS_PUBLISH_INTERVAL_NS
        {
            *shared.tcp_stats.lock() = stack.tcp_worker_stats();
            last_stats_publish_ns = now_ns;
        }

        if had_cmd || stats.rx_frames > 0 || stats.tx_frames > 0 || stack.has_pending_tcp_tx() {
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
                            let recheck = stack.poll_once_with_tcp_event_hook(now_ns, |ev| {
                                tracker.handle_tcp_event(ev, hook, None)
                            });
                            tracker.drain_events(&mut stack, hook, None);
                            if recheck.rx_frames == 0
                                && recheck.tx_frames == 0
                                && !stack.has_pending_tcp_tx()
                                && !shared.stop.load(Ordering::Acquire)
                                && !shared.has_commands.load(Ordering::Acquire)
                                && let Some(sleep) = clamp_park_timeout(&stack, now_ns, idle_sleep)
                            {
                                *shared.tcp_stats.lock() = stack.tcp_worker_stats();
                                last_stats_publish_ns = now_ns;
                                thread::park_timeout(sleep);
                                now_ns = start.elapsed().as_nanos() as u64;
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

    // Drain any commands enqueued before shutdown so pending `AttachTcpLifetime`s wait for real
    // `rte_flow` teardown and receive any teardown errors, while new dials fail promptly.
    let pre_shutdown_cmds = mem::take(&mut *shared.commands.lock());
    for cmd in pre_shutdown_cmds {
        match cmd {
            WorkerCommand::AttachTcpLifetime { id, lifetime } => {
                tracker.attach_tcp_lifetime(&stack, id, lifetime);
            }
            other => fail_stopped_command(other),
        }
    }

    // Shut down active TCP state, reap closed UDP sockets, release all shared-NIC `rte_flow`
    // rules, and confirm all pending disposal receipts only AFTER teardown finishes.
    stack.shutdown_tcp();
    let now_ns = start.elapsed().as_nanos() as u64;
    let _ = stack.poll_once(now_ns);
    tracker.drain_events(&mut stack, hook, None);
    tracker.release_all(hook, &shared.shutdown_release_errors);

    // Mark `stopped` while holding `shared.commands` so no concurrent `attach_tcp_lifetime` can
    // slip between `release_all` and `stopped = true`. Publish final monotonic stats after
    // `shutdown_tcp` so cumulative byte/retransmit/ECN/RTO totals never regress to zero.
    let final_stats = stack.tcp_worker_stats();
    let tail_cmds = {
        let mut guard = shared.commands.lock();
        *shared.tcp_stats.lock() = final_stats;
        shared.stopped.store(true, Ordering::Release);
        shared.has_commands.store(false, Ordering::Release);
        mem::take(&mut *guard)
    };
    for cmd in tail_cmds {
        match cmd {
            WorkerCommand::AttachTcpLifetime { id, lifetime } => {
                finish_with_retained_error(
                    &mut shared.shutdown_release_errors.lock(),
                    id,
                    lifetime,
                );
            }
            other => fail_stopped_command(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use aioduct_dpdk_net::{LinkProfile, SimNetwork};

    use super::*;

    #[derive(Default)]
    struct RecordingFlowHook {
        udp_bound: Mutex<Vec<u16>>,
        udp_released: Mutex<Vec<u16>>,
        tcp_listeners_bound: Mutex<Vec<u16>>,
        tcp_listeners_released: Mutex<Vec<u16>>,
        tcp_conns_bound: Mutex<Vec<TcpTuple>>,
        tcp_conns_released: Mutex<Vec<TcpTuple>>,
    }

    impl FlowHook for RecordingFlowHook {
        fn on_bind_udp(&self, port: u16) -> Result<(), AioductDpdkError> {
            self.udp_bound.lock().push(port);
            Ok(())
        }

        fn on_release_udp(&self, port: u16) {
            self.udp_released.lock().push(port);
        }

        fn on_bind_tcp_listener(&self, port: u16) -> Result<(), AioductDpdkError> {
            self.tcp_listeners_bound.lock().push(port);
            Ok(())
        }

        fn on_release_tcp_listener(&self, port: u16) {
            self.tcp_listeners_released.lock().push(port);
        }

        fn on_bind_tcp_conn(&self, tuple: TcpTuple) -> Result<(), AioductDpdkError> {
            self.tcp_conns_bound.lock().push(tuple);
            Ok(())
        }

        fn on_release_tcp_conn(&self, tuple: TcpTuple) -> Result<(), AioductDpdkError> {
            self.tcp_conns_released.lock().push(tuple);
            Ok(())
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
            fn on_bind_udp(&self, port: u16) -> Result<(), AioductDpdkError> {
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
        let worker = DpdkWorker::spawn(
            "test-exclusive-timeout".into(),
            net.attach_port(MacAddr::ZERO, Arc::new(AtomicWaker::new())),
            NetConfig::new(Ipv4Addr::LOCALHOST, 8, Ipv4Addr::LOCALHOST),
            Box::new(DelayedHook {
                started,
                resume: Mutex::new(wait),
                released,
            }),
            PollMode::default(),
            None,
        )
        .unwrap();
        let handle = worker.handle();
        let (done, completed) = mpsc::channel();
        thread::scope(|scope| {
            scope.spawn(|| {
                let result = handle.bind_udp_inner(
                    Some(42000),
                    BindMode::Exclusive,
                    Duration::from_millis(200),
                );
                done.send(result.unwrap_err().kind()).unwrap();
            });
            assert_eq!(starts.recv_timeout(Duration::from_secs(1)).unwrap(), 42000);
            let queued = handle.bind_udp_inner(Some(42001), BindMode::Exclusive, Duration::ZERO);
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
        let _marker = handle.bind_udp(Some(42002)).unwrap();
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
        let worker = DpdkWorker::spawn(
            "test-adaptive-wake".to_owned(),
            dev,
            NetConfig::new(Ipv4Addr::new(10, 0, 0, 1), 24, Ipv4Addr::new(10, 0, 0, 1)),
            Box::new(NoopFlowHook),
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
        let sock = worker.handle().bind_udp(Some(42000)).unwrap();
        drop(sock);
        worker.shutdown();
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "adaptive worker failed to wake promptly from park_timeout: {:?}",
            t0.elapsed()
        );
    }

    #[test]
    fn worker_shutdown_releases_active_udp_and_tcp_flows_even_if_handles_outlive_worker() {
        let net = SimNetwork::new(LinkProfile::default());
        let dev = net.attach_port(
            MacAddr::new([0x02, 0x10, 0x00, 0x00, 0x00, 0x02]),
            Arc::new(AtomicWaker::new()),
        );
        let hook = Arc::new(RecordingFlowHook::default());
        let worker = DpdkWorker::spawn(
            "test-flow-cleanup".to_owned(),
            dev,
            NetConfig::new(Ipv4Addr::new(10, 0, 0, 2), 24, Ipv4Addr::new(10, 0, 0, 1)),
            Box::new(Arc::clone(&hook)),
            PollMode::default(),
            None,
        )
        .unwrap();

        let dropped_sock = worker.handle().bind_udp(Some(43001)).unwrap();
        let held_sock = worker.handle().bind_udp(Some(43002)).unwrap();
        let held_listener = worker.handle().listen_tcp(Some(8080)).unwrap();
        let held_conn = worker
            .handle()
            .connect_tcp(
                SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 9), 8080),
                Some(43003),
            )
            .unwrap();
        drop(dropped_sock);

        worker.shutdown();
        // Keep handles alive until after shutdown completes.
        assert_eq!(held_sock.bound_addr().port(), 43002);
        assert_eq!(held_listener.local_addr().port(), 8080);
        assert_eq!(held_conn.local_addr().map(|a| a.port()), Some(43003));
        drop(held_sock);
        drop(held_listener);
        drop(held_conn);

        let mut udp_bound = hook.udp_bound.lock().clone();
        let mut udp_released = hook.udp_released.lock().clone();
        udp_bound.sort_unstable();
        udp_released.sort_unstable();
        assert_eq!(udp_bound, vec![43001, 43002]);
        assert_eq!(udp_released, vec![43001, 43002]);
        assert_eq!(*hook.tcp_listeners_bound.lock(), vec![8080]);
        assert_eq!(*hook.tcp_listeners_released.lock(), vec![8080]);
        assert_eq!(hook.tcp_conns_bound.lock().len(), 1);
        assert_eq!(
            *hook.tcp_conns_released.lock(),
            *hook.tcp_conns_bound.lock()
        );
    }

    #[test]
    fn failed_active_and_passive_tcp_flow_bind_emit_zero_syn_or_syn_ack() {
        struct RejectTcpConnHook {
            passive_attempts: Mutex<Vec<TcpTuple>>,
        }

        impl FlowHook for RejectTcpConnHook {
            fn on_bind_udp(&self, _port: u16) -> Result<(), AioductDpdkError> {
                Ok(())
            }
            fn on_release_udp(&self, _port: u16) {}
            fn on_bind_tcp_conn(&self, tuple: TcpTuple) -> Result<(), AioductDpdkError> {
                self.passive_attempts.lock().push(tuple);
                Err(AioductDpdkError::Ffi {
                    op: "rte_flow_create_tcp",
                    code: -28,
                })
            }
        }

        let net = SimNetwork::new(LinkProfile::default());
        let mac_a = MacAddr::new([0x02, 0x20, 0x00, 0x00, 0x00, 0x01]);
        let mac_b = MacAddr::new([0x02, 0x20, 0x00, 0x00, 0x00, 0x02]);
        let ip_a = Ipv4Addr::new(10, 20, 0, 1);
        let ip_b = Ipv4Addr::new(10, 20, 0, 2);

        let dev_a = net.attach_port(mac_a, Arc::new(AtomicWaker::new()));
        let dev_b = net.attach_port(mac_b, Arc::new(AtomicWaker::new()));

        let reject_a = Arc::new(RejectTcpConnHook {
            passive_attempts: Mutex::new(Vec::new()),
        });
        let observe_b = Arc::new(RecordingFlowHook::default());

        let worker_a = DpdkWorker::spawn(
            "test-active-reject".to_owned(),
            dev_a,
            NetConfig::new(ip_a, 24, ip_a),
            Box::new(Arc::clone(&reject_a)),
            PollMode::Adaptive {
                idle_spins: 16,
                idle_sleep: Duration::from_millis(1),
            },
            None,
        )
        .unwrap();
        let worker_b = DpdkWorker::spawn(
            "test-passive-observe".to_owned(),
            dev_b,
            NetConfig::new(ip_b, 24, ip_b),
            Box::new(Arc::clone(&observe_b)),
            PollMode::Adaptive {
                idle_spins: 16,
                idle_sleep: Duration::from_millis(1),
            },
            None,
        )
        .unwrap();

        worker_a.handle().insert_static_neighbor(ip_b, mac_b);
        worker_b.handle().insert_static_neighbor(ip_a, mac_a);
        let _listener_b = worker_b.handle().listen_tcp(Some(9000)).unwrap();

        // Active connect fails inside `on_bind_tcp_conn`: ZERO SYN may reach worker_b!
        let err = worker_a
            .handle()
            .connect_tcp(SocketAddrV4::new(ip_b, 9000), Some(40001))
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
        thread::sleep(Duration::from_millis(25));
        assert!(
            observe_b.tcp_conns_bound.lock().is_empty(),
            "orphaned SYN reached peer despite failed active flow bind"
        );

        // Now verify passive reject: listener on worker_a rejects `on_bind_tcp_conn` before SYN-ACK.
        let _listener_a = worker_a.handle().listen_tcp(Some(9001)).unwrap();
        let _dial_b = worker_b
            .handle()
            .connect_tcp(SocketAddrV4::new(ip_a, 9001), Some(40002))
            .unwrap();
        thread::sleep(Duration::from_millis(30));
        assert!(
            !reject_a.passive_attempts.lock().is_empty(),
            "passive SYN should have triggered on_bind_tcp_conn"
        );

        worker_a.shutdown();
        worker_b.shutdown();
    }

    #[test]
    fn connect_tcp_preserves_semantic_io_error_kinds_and_revokes_unclaimed_async_dial() {
        use aioduct_dpdk_net::{OffloadCaps, RxPacket, SimPacketDevice, TxPacket};

        struct IsolatedSimDevice(SimPacketDevice);

        impl PacketDevice for IsolatedSimDevice {
            fn mac_addr(&self) -> MacAddr {
                self.0.mac_addr()
            }
            fn mtu(&self) -> u16 {
                self.0.mtu()
            }
            fn offloads(&self) -> OffloadCaps {
                self.0.offloads()
            }
            fn receives_arp(&self) -> bool {
                false
            }
            fn rx_burst(&mut self, out: &mut Vec<RxPacket>, max: usize) -> usize {
                self.0.rx_burst(out, max)
            }
            fn tx_burst(&mut self, frames: &mut Vec<TxPacket>) -> usize {
                self.0.tx_burst(frames)
            }
            fn alloc_tx_buf(&mut self, min_cap: usize) -> Vec<u8> {
                self.0.alloc_tx_buf(min_cap)
            }
            fn recycle_rx_buf(&mut self, buf: Vec<u8>) {
                self.0.recycle_rx_buf(buf);
            }
        }

        struct BlockingUdpHook {
            udp_started: mpsc::Sender<u16>,
            udp_resume: Mutex<mpsc::Receiver<()>>,
            tcp_conns_bound: Mutex<Vec<TcpTuple>>,
        }

        impl FlowHook for BlockingUdpHook {
            fn on_bind_udp(&self, port: u16) -> Result<(), AioductDpdkError> {
                self.udp_started.send(port).unwrap();
                if port == 44000 {
                    self.udp_resume
                        .lock()
                        .recv_timeout(Duration::from_secs(3))
                        .unwrap();
                }
                Ok(())
            }
            fn on_release_udp(&self, _port: u16) {}
            fn on_bind_tcp_conn(&self, tuple: TcpTuple) -> Result<(), AioductDpdkError> {
                self.tcp_conns_bound.lock().push(tuple);
                Ok(())
            }
        }

        let (udp_started_tx, udp_started_rx) = mpsc::channel();
        let (udp_resume_tx, udp_resume_rx) = mpsc::channel();
        let hook = Arc::new(BlockingUdpHook {
            udp_started: udp_started_tx,
            udp_resume: Mutex::new(udp_resume_rx),
            tcp_conns_bound: Mutex::new(Vec::new()),
        });

        let net = SimNetwork::new(LinkProfile::default());
        let dev = IsolatedSimDevice(net.attach_port(
            MacAddr::new([0x02, 0x30, 0x00, 0x00, 0x00, 0x01]),
            Arc::new(AtomicWaker::new()),
        ));
        let worker = DpdkWorker::spawn(
            "test-semantic-err-and-revoke".to_owned(),
            dev,
            NetConfig::new(Ipv4Addr::new(10, 30, 0, 1), 24, Ipv4Addr::new(10, 30, 0, 1)),
            Box::new(Arc::clone(&hook)),
            PollMode::default(),
            None,
        )
        .unwrap();
        let handle = worker.handle();

        // 1. Missing static neighbor on isolated queue surfaces `ErrorKind::HostUnreachable`.
        let unreachable_err = handle
            .connect_tcp(SocketAddrV4::new(Ipv4Addr::new(10, 30, 0, 9), 8080), None)
            .unwrap_err();
        assert_eq!(unreachable_err.kind(), io::ErrorKind::HostUnreachable);

        // 2. Duplicate fixed TCP listener port surfaces `ErrorKind::AddrInUse`.
        let _listener = handle.listen_tcp(Some(9100)).unwrap();
        let in_use_err = handle.listen_tcp(Some(9100)).unwrap_err();
        assert_eq!(in_use_err.kind(), io::ErrorKind::AddrInUse);

        // 3. Dropping an unclaimed `ConnectTcpReply` while the worker is blocked revokes it
        //    before `on_bind_tcp_conn` or any `SYN` can execute.
        handle.insert_static_neighbor(
            Ipv4Addr::new(10, 30, 0, 2),
            MacAddr::new([0x02, 0x30, 0x00, 0x00, 0x00, 0x02]),
        );
        thread::scope(|scope| {
            let h = handle.clone();
            let blocker = scope.spawn(move || h.bind_udp(Some(44000)).unwrap());
            assert_eq!(
                udp_started_rx.recv_timeout(Duration::from_secs(1)).unwrap(),
                44000
            );
            let queued_reply = handle
                .connect_tcp_async(SocketAddrV4::new(Ipv4Addr::new(10, 30, 0, 2), 8080), None);
            drop(queued_reply);
            udp_resume_tx.send(()).unwrap();
            let _sock = blocker.join().unwrap();
        });
        let _barrier = handle.bind_udp(Some(44001)).unwrap();
        assert!(
            hook.tcp_conns_bound.lock().is_empty(),
            "revoked ConnectTcpReply should not invoke on_bind_tcp_conn"
        );

        // 4. Async connect against a stopped worker surfaces `ErrorKind::BrokenPipe`.
        worker.shutdown();
        let mut stopped_reply =
            handle.connect_tcp_async(SocketAddrV4::new(Ipv4Addr::new(10, 30, 0, 2), 8080), None);
        let mut cx = Context::from_waker(Waker::noop());
        match Pin::new(&mut stopped_reply).poll(&mut cx) {
            Poll::Ready(Err(err)) => assert_eq!(err.kind(), io::ErrorKind::BrokenPipe),
            other => panic!("expected Ready(Err(BrokenPipe)), got {other:?}"),
        }
    }

    #[test]
    fn arc_dyn_flow_hook_delegates_through_blanket_impl() {
        let recorded = Arc::new(Mutex::new(Vec::new()));
        struct DynHook(Arc<Mutex<Vec<(bool, u16)>>>);
        impl FlowHook for DynHook {
            fn on_bind_udp(&self, port: u16) -> Result<(), AioductDpdkError> {
                self.0.lock().push((true, port));
                Ok(())
            }
            fn on_release_udp(&self, port: u16) {
                self.0.lock().push((false, port));
            }
        }
        let dyn_hook: Arc<dyn FlowHook> = Arc::new(DynHook(Arc::clone(&recorded)));
        let boxed: Box<dyn FlowHook> = Box::new(Arc::clone(&dyn_hook));
        boxed.on_bind_udp(4433).unwrap();
        boxed.on_release_udp(4433);
        assert_eq!(*recorded.lock(), vec![(true, 4433), (false, 4433)]);
    }
}
