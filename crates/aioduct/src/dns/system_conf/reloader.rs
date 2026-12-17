//! Lazy, rate-limited, async-safe system DNS configuration reloader with
//! [`EndpointView`] rotation on upstream topology changes.

#![forbid(unsafe_code)]

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use super::{ReloadOutcome, ReloadStamp, reload_system_conf_if_changed};
use crate::AioductError;
pub(crate) use crate::dns::config::CurrentSystemConfig;
use crate::dns::config::SystemConfigSnapshot;
use crate::runtime::EndpointView;

/// Minimum allowed interval between automatic system DNS configuration checks.
pub(crate) const MIN_RELOAD_INTERVAL: Duration = Duration::from_secs(5);
/// Default interval between automatic system DNS configuration checks.
pub(crate) const DEFAULT_RELOAD_INTERVAL: Duration = MIN_RELOAD_INTERVAL;

trait SystemConfLoader: Send + Sync + 'static {
    fn reload_if_changed(
        &self,
        prev_stamp: Option<&ReloadStamp>,
    ) -> Result<ReloadOutcome, AioductError>;
}

struct OsSystemConfLoader;

impl SystemConfLoader for OsSystemConfLoader {
    fn reload_if_changed(
        &self,
        prev_stamp: Option<&ReloadStamp>,
    ) -> Result<ReloadOutcome, AioductError> {
        reload_system_conf_if_changed(prev_stamp)
    }
}

struct StaticSystemConfLoader;

impl SystemConfLoader for StaticSystemConfLoader {
    fn reload_if_changed(
        &self,
        _prev_stamp: Option<&ReloadStamp>,
    ) -> Result<ReloadOutcome, AioductError> {
        Ok(ReloadOutcome::Unchanged)
    }
}

struct SystemConfigState {
    snapshot: Arc<SystemConfigSnapshot>,
    view: EndpointView,
    generation: u64,
    last_checked: Option<Instant>,
    stamp: Option<ReloadStamp>,
    reload_in_flight: bool,
}

impl SystemConfigState {
    fn current(&self) -> CurrentSystemConfig {
        CurrentSystemConfig {
            snapshot: Arc::clone(&self.snapshot),
            view: self.view.clone(),
            generation: self.generation,
        }
    }

    fn apply_outcome(&mut self, now: Instant, outcome: Result<ReloadOutcome, AioductError>) {
        if self.last_checked.is_none_or(|prev| now > prev) {
            self.last_checked = Some(now);
        }
        match outcome {
            Ok(ReloadOutcome::Unchanged) | Err(_) => {
                // Preserve prior confirmed configuration on transient reload errors.
            }
            Ok(ReloadOutcome::Updated { snapshot, stamp }) => {
                self.stamp = Some(stamp);
                if !self.snapshot.topology_matches(&snapshot) {
                    self.view = EndpointView::new();
                    self.generation = self.generation.saturating_add(1);
                }
                if *self.snapshot != *snapshot {
                    self.snapshot = Arc::from(snapshot);
                }
            }
        }
    }
}

/// Ensures `reload_in_flight` is always cleared even if a blocking reload task
/// is cancelled before starting or unwinds unexpectedly.
struct InFlightGuard {
    state: Arc<Mutex<SystemConfigState>>,
    active: bool,
}

impl InFlightGuard {
    fn new(state: Arc<Mutex<SystemConfigState>>) -> Self {
        Self {
            state,
            active: true,
        }
    }

    fn finish(
        mut self,
        now: Instant,
        outcome: Result<ReloadOutcome, AioductError>,
    ) -> CurrentSystemConfig {
        let mut guard = self.state.lock();
        guard.apply_outcome(now, outcome);
        guard.reload_in_flight = false;
        self.active = false;
        guard.current()
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if self.active {
            let mut guard = self.state.lock();
            guard.reload_in_flight = false;
        }
    }
}

enum ReloadAction {
    UseCurrent(CurrentSystemConfig),
    RunReload {
        prev_stamp: Option<ReloadStamp>,
        guard: InFlightGuard,
    },
}

/// Shared, lazily reloaded system DNS configuration with automatic
/// [`EndpointView`] rotation on upstream topology changes.
#[derive(Clone)]
pub(crate) struct SystemConfig {
    state: Arc<Mutex<SystemConfigState>>,
    loader: Arc<dyn SystemConfLoader>,
    reload_interval: Duration,
    reloads_enabled: bool,
}

impl fmt::Debug for SystemConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let current = self.current();
        f.debug_struct("SystemConfig")
            .field("generation", &current.generation)
            .field("reload_interval", &self.reload_interval)
            .field("snapshot", &current.snapshot)
            .finish()
    }
}

impl SystemConfig {
    /// Loads the current OS DNS configuration and returns a lazily reloadable
    /// [`SystemConfig`] whose reload interval anchors on the first runtime-clock
    /// check.
    pub(crate) fn from_system() -> Result<Self, AioductError> {
        let loader: Arc<dyn SystemConfLoader> = Arc::new(OsSystemConfLoader);
        Self::from_loader_with_initial(loader, None)
    }

    /// Creates a non-reloading [`SystemConfig`] backed by an explicit snapshot.
    pub(crate) fn from_snapshot(snapshot: SystemConfigSnapshot) -> Self {
        Self {
            state: Arc::new(Mutex::new(SystemConfigState {
                snapshot: Arc::new(snapshot),
                view: EndpointView::new(),
                generation: 0,
                last_checked: None,
                stamp: None,
                reload_in_flight: false,
            })),
            loader: Arc::new(StaticSystemConfLoader),
            reload_interval: DEFAULT_RELOAD_INTERVAL,
            reloads_enabled: false,
        }
    }

    #[cfg(test)]
    fn from_loader(loader: Arc<dyn SystemConfLoader>, now: Instant) -> Result<Self, AioductError> {
        Self::from_loader_with_initial(loader, Some(now))
    }

    fn from_loader_with_initial(
        loader: Arc<dyn SystemConfLoader>,
        last_checked: Option<Instant>,
    ) -> Result<Self, AioductError> {
        let (snapshot, stamp) = match loader.reload_if_changed(None)? {
            ReloadOutcome::Updated { snapshot, stamp } => (Arc::from(snapshot), Some(stamp)),
            ReloadOutcome::Unchanged => (Arc::new(SystemConfigSnapshot::default()), None),
        };
        Ok(Self {
            state: Arc::new(Mutex::new(SystemConfigState {
                snapshot,
                view: EndpointView::new(),
                generation: 0,
                last_checked,
                stamp,
                reload_in_flight: false,
            })),
            loader,
            reload_interval: DEFAULT_RELOAD_INTERVAL,
            reloads_enabled: true,
        })
    }

    /// Overrides the minimum interval between reload checks, clamping values
    /// below [`MIN_RELOAD_INTERVAL`] (5 seconds) up to [`MIN_RELOAD_INTERVAL`].
    #[cfg(test)]
    pub(crate) fn with_reload_interval(mut self, interval: Duration) -> Self {
        self.reload_interval = interval.max(MIN_RELOAD_INTERVAL);
        self
    }

    /// Returns the effective reload interval (always `>= 5s`).
    #[cfg(test)]
    pub(crate) fn reload_interval(&self) -> Duration {
        self.reload_interval
    }

    /// Returns the currently active configuration snapshot, view, and
    /// generation without performing any I/O.
    pub(crate) fn current(&self) -> CurrentSystemConfig {
        self.state.lock().current()
    }

    /// Synchronously reloads OS DNS configuration if `options.no_reload` is
    /// false, at least `reload_interval` has elapsed since the last check, and
    /// no other reload is already in flight.
    ///
    /// Intended for synchronous/blocking callers and unit tests; async
    /// executors must call [`Self::reload_if_needed`] instead so filesystem and
    /// OS calls never block an async worker thread.
    #[cfg(test)]
    pub(crate) fn reload_sync_if_needed(&self, now: Instant) -> CurrentSystemConfig {
        match self.begin_reload(now) {
            ReloadAction::UseCurrent(current) => current,
            ReloadAction::RunReload { prev_stamp, guard } => {
                let outcome = self.loader.reload_if_changed(prev_stamp.as_ref());
                guard.finish(now, outcome)
            }
        }
    }

    /// Asynchronously reloads OS DNS configuration off-executor if
    /// `options.no_reload` is false, reloading is enabled, at least
    /// `reload_interval` has elapsed, and no other reload is already in flight.
    ///
    /// Uses `blocking::unblock` when a built-in native runtime feature is
    /// enabled, and a dedicated worker thread fallback otherwise. The internal
    /// `parking_lot::Mutex` is never held across `.await` or I/O, and dropping
    /// the returned future before completion safely clears the in-flight flag.
    pub(crate) async fn reload_if_needed(&self, now: Instant) -> CurrentSystemConfig {
        match self.begin_reload(now) {
            ReloadAction::UseCurrent(current) => current,
            ReloadAction::RunReload { prev_stamp, guard } => {
                let loader = Arc::clone(&self.loader);
                #[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
                {
                    blocking::unblock(move || {
                        let outcome = loader.reload_if_changed(prev_stamp.as_ref());
                        guard.finish(now, outcome)
                    })
                    .await
                }
                #[cfg(not(any(feature = "tokio", feature = "smol", feature = "compio")))]
                {
                    let (tx, rx) = futures_channel::oneshot::channel();
                    let spawn = std::thread::Builder::new()
                        .name("aioduct-dns-reload".to_owned())
                        .spawn(move || {
                            let outcome = loader.reload_if_changed(prev_stamp.as_ref());
                            let _ = tx.send(guard.finish(now, outcome));
                        });
                    if spawn.is_err() {
                        return self.current();
                    }
                    rx.await.unwrap_or_else(|_| self.current())
                }
            }
        }
    }

    fn begin_reload(&self, now: Instant) -> ReloadAction {
        let mut guard = self.state.lock();
        if !self.reloads_enabled
            || guard.snapshot.config.options.no_reload
            || guard.reload_in_flight
        {
            return ReloadAction::UseCurrent(guard.current());
        }
        let Some(last_checked) = guard.last_checked else {
            // Anchor lazily on the first runtime-clock check so constructors
            // stay runtime-independent and virtual clocks that already advanced
            // before construction do not trigger a spurious immediate reload.
            guard.last_checked = Some(now);
            return ReloadAction::UseCurrent(guard.current());
        };
        if now.saturating_duration_since(last_checked) < self.reload_interval {
            return ReloadAction::UseCurrent(guard.current());
        }
        guard.reload_in_flight = true;
        let prev_stamp = guard.stamp.clone();
        drop(guard);

        ReloadAction::RunReload {
            prev_stamp,
            guard: InFlightGuard::new(Arc::clone(&self.state)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::dns::config::{DnsConfig, DomainRoute, NameServer};
    use crate::dns::hosts::HostsTable;
    use crate::dns::system_conf::{FileStamp, assemble_unix_snapshot, read_hosts_file_optional};

    struct SequenceLoader {
        calls: AtomicUsize,
        responses: Mutex<Vec<Result<ReloadOutcome, AioductError>>>,
    }

    impl SequenceLoader {
        fn new(responses: Vec<Result<ReloadOutcome, AioductError>>) -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicUsize::new(0),
                responses: Mutex::new(responses),
            })
        }

        fn call_count(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl SystemConfLoader for SequenceLoader {
        fn reload_if_changed(
            &self,
            _prev_stamp: Option<&ReloadStamp>,
        ) -> Result<ReloadOutcome, AioductError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let mut responses = self.responses.lock();
            if responses.is_empty() {
                Ok(ReloadOutcome::Unchanged)
            } else {
                responses.remove(0)
            }
        }
    }

    fn snapshot_with_ns(addr: &str) -> SystemConfigSnapshot {
        let mut snap = SystemConfigSnapshot::default();
        snap.config.name_servers = vec![NameServer::udp(addr.parse().unwrap())];
        snap
    }

    fn updated(snapshot: SystemConfigSnapshot) -> Result<ReloadOutcome, AioductError> {
        Ok(ReloadOutcome::Updated {
            snapshot: Box::new(snapshot),
            stamp: ReloadStamp::AlwaysRefresh,
        })
    }

    #[test]
    fn enforces_minimum_reload_interval_and_rate_limits_checks() {
        let t0 = Instant::now();
        let loader = SequenceLoader::new(vec![
            updated(snapshot_with_ns("1.1.1.1:53")),
            updated(snapshot_with_ns("8.8.8.8:53")),
        ]);

        let cfg = SystemConfig::from_loader(Arc::clone(&loader) as Arc<dyn SystemConfLoader>, t0)
            .unwrap()
            .with_reload_interval(Duration::from_secs(1));
        assert_eq!(cfg.reload_interval(), MIN_RELOAD_INTERVAL);
        assert_eq!(loader.call_count(), 1);

        let initial = cfg.current();
        assert_eq!(initial.generation, 0);

        // Before 5s elapses, no reload runs.
        let before = cfg.reload_sync_if_needed(t0 + Duration::from_secs(4));
        assert_eq!(loader.call_count(), 1);
        assert_eq!(before.generation, 0);
        assert_eq!(before.view, initial.view);

        // At 5s, reload runs and rotates EndpointView + increments generation.
        let after = cfg.reload_sync_if_needed(t0 + Duration::from_secs(5));
        assert_eq!(loader.call_count(), 2);
        assert_eq!(after.generation, 1);
        assert_ne!(after.view, initial.view);
        assert_eq!(
            after.snapshot.config.name_servers,
            vec![NameServer::udp("8.8.8.8:53".parse().unwrap())]
        );
    }

    #[test]
    fn rotates_endpoint_view_on_domain_route_change_only_not_hosts_or_options() {
        let t0 = Instant::now();
        let base = snapshot_with_ns("1.1.1.1:53");

        let mut hosts_only = base.clone();
        hosts_only.hosts = HostsTable::parse("10.0.0.5 api.local");
        hosts_only.config.options.ndots = 5;

        let mut route_changed = hosts_only.clone();
        route_changed.config.domain_routes.push(DomainRoute {
            domain: "vpn.internal".to_owned(),
            name_servers: vec![NameServer::udp("10.53.0.1:53".parse().unwrap())],
            search_order: Some(10),
            timeout: None,
        });

        let loader = SequenceLoader::new(vec![
            updated(base),
            updated(hosts_only),
            updated(route_changed),
        ]);

        let cfg = SystemConfig::from_loader(Arc::clone(&loader) as Arc<dyn SystemConfLoader>, t0)
            .unwrap();
        let initial = cfg.current();

        // Hosts + options update refreshes snapshot WITHOUT rotating EndpointView.
        let after_hosts_update = cfg.reload_sync_if_needed(t0 + Duration::from_secs(5));
        assert_eq!(after_hosts_update.generation, 0);
        assert_eq!(after_hosts_update.view, initial.view);
        assert!(
            after_hosts_update
                .snapshot
                .hosts
                .lookup("api.local", 80)
                .is_some()
        );
        assert_eq!(after_hosts_update.snapshot.config.options.ndots, 5);

        // DomainRoute change rotates EndpointView and bumps generation.
        let after_route_change = cfg.reload_sync_if_needed(t0 + Duration::from_secs(10));
        assert_eq!(after_route_change.generation, 1);
        assert_ne!(after_route_change.view, initial.view);
        assert_eq!(after_route_change.snapshot.config.domain_routes.len(), 1);
    }

    #[test]
    fn honors_no_reload_and_preserves_snapshot_on_transient_errors() {
        let t0 = Instant::now();
        let mut no_reload_snap = snapshot_with_ns("1.1.1.1:53");
        no_reload_snap.config.options.no_reload = true;

        let loader = SequenceLoader::new(vec![
            updated(no_reload_snap),
            updated(snapshot_with_ns("9.9.9.9:53")),
        ]);
        let cfg = SystemConfig::from_loader(Arc::clone(&loader) as Arc<dyn SystemConfLoader>, t0)
            .unwrap();
        let after = cfg.reload_sync_if_needed(t0 + Duration::from_secs(60));
        assert_eq!(loader.call_count(), 1);
        assert_eq!(
            after.snapshot.config.name_servers,
            vec![NameServer::udp("1.1.1.1:53".parse().unwrap())]
        );

        // Transient reload errors keep prior snapshot and EndpointView intact.
        let err_loader = SequenceLoader::new(vec![
            updated(snapshot_with_ns("1.1.1.1:53")),
            Err(AioductError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "transient read error",
            ))),
        ]);
        let err_cfg =
            SystemConfig::from_loader(Arc::clone(&err_loader) as Arc<dyn SystemConfLoader>, t0)
                .unwrap();
        let before = err_cfg.current();
        let after_err = err_cfg.reload_sync_if_needed(t0 + Duration::from_secs(10));
        assert_eq!(after_err.generation, before.generation);
        assert_eq!(after_err.view, before.view);
        assert_eq!(after_err.snapshot, before.snapshot);
    }

    #[test]
    fn file_stamp_skips_unchanged_and_detects_atomic_rename_replacement() {
        struct TempUnixLoader {
            resolv: PathBuf,
            hosts: PathBuf,
            reads: AtomicUsize,
        }

        impl SystemConfLoader for TempUnixLoader {
            fn reload_if_changed(
                &self,
                prev_stamp: Option<&ReloadStamp>,
            ) -> Result<ReloadOutcome, AioductError> {
                let stamp = ReloadStamp::Files(vec![
                    FileStamp::from_path(&self.resolv),
                    FileStamp::from_path(&self.hosts),
                ]);
                if prev_stamp == Some(&stamp) {
                    return Ok(ReloadOutcome::Unchanged);
                }
                self.reads.fetch_add(1, Ordering::SeqCst);
                let resolv_bytes = fs::read(&self.resolv)?;
                let resolv_text = String::from_utf8_lossy(&resolv_bytes);
                let (hosts, _) = read_hosts_file_optional(&self.hosts);
                let snapshot = assemble_unix_snapshot(&resolv_text, hosts, None);
                Ok(ReloadOutcome::Updated {
                    snapshot: Box::new(snapshot),
                    stamp,
                })
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let resolv = dir.path().join("resolv.conf");
        let hosts = dir.path().join("hosts");
        fs::write(&resolv, "nameserver 1.1.1.1\n").unwrap();
        fs::write(&hosts, "127.0.0.1 localhost\n").unwrap();

        let loader = Arc::new(TempUnixLoader {
            resolv: resolv.clone(),
            hosts: hosts.clone(),
            reads: AtomicUsize::new(0),
        });
        let t0 = Instant::now();
        let cfg = SystemConfig::from_loader(Arc::clone(&loader) as Arc<dyn SystemConfLoader>, t0)
            .unwrap();
        assert_eq!(loader.reads.load(Ordering::SeqCst), 1);

        // Unchanged metadata skips re-reading the files.
        let unchanged = cfg.reload_sync_if_needed(t0 + Duration::from_secs(5));
        assert_eq!(loader.reads.load(Ordering::SeqCst), 1);
        assert_eq!(unchanged.generation, 0);

        // Atomic write-temp + rename with same byte length changes inode on Unix
        // (and size/mtime if different) and rotates EndpointView.
        let tmp_resolv = dir.path().join("resolv.conf.tmp");
        fs::write(&tmp_resolv, "nameserver 8.8.8.8\n").unwrap();
        fs::rename(&tmp_resolv, &resolv).unwrap();

        let updated = cfg.reload_sync_if_needed(t0 + Duration::from_secs(10));
        assert_eq!(loader.reads.load(Ordering::SeqCst), 2);
        assert_eq!(updated.generation, 1);
        assert_ne!(updated.view, unchanged.view);
        assert_eq!(
            updated.snapshot.config.name_servers,
            vec![NameServer::udp("8.8.8.8:53".parse().unwrap())]
        );
    }

    #[test]
    fn from_snapshot_is_static_and_formats_debug() {
        let snap = SystemConfigSnapshot {
            config: DnsConfig {
                name_servers: vec![NameServer::udp("9.9.9.9:53".parse().unwrap())],
                ..DnsConfig::default()
            },
            ..SystemConfigSnapshot::default()
        };
        let t0 = Instant::now();
        let cfg = SystemConfig::from_snapshot(snap.clone());
        let after = cfg.reload_sync_if_needed(t0 + Duration::from_secs(60));
        assert_eq!(after.generation, 0);
        assert_eq!(*after.snapshot, snap);
        assert!(format!("{cfg:?}").contains("SystemConfig"));
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn async_reload_runs_off_executor_and_rotates_view_on_tokio() {
        let t0 = Instant::now();
        let loader = SequenceLoader::new(vec![
            updated(snapshot_with_ns("1.1.1.1:53")),
            updated(snapshot_with_ns("10.0.0.53:53")),
        ]);
        let cfg = SystemConfig::from_loader(Arc::clone(&loader) as Arc<dyn SystemConfLoader>, t0)
            .unwrap();
        let before = cfg.current();
        let after = cfg.reload_if_needed(t0 + Duration::from_secs(5)).await;
        assert_eq!(after.generation, 1);
        assert_ne!(after.view, before.view);
        assert_eq!(
            after.snapshot.config.name_servers,
            vec![NameServer::udp("10.0.0.53:53".parse().unwrap())]
        );
    }

    #[cfg(feature = "smol")]
    #[test]
    fn async_reload_runs_off_executor_on_smol() {
        smol::block_on(async {
            let t0 = Instant::now();
            let loader = SequenceLoader::new(vec![
                updated(snapshot_with_ns("1.1.1.1:53")),
                updated(snapshot_with_ns("9.9.9.9:53")),
            ]);
            let cfg =
                SystemConfig::from_loader(Arc::clone(&loader) as Arc<dyn SystemConfLoader>, t0)
                    .unwrap();
            let before = cfg.current();
            let after = cfg.reload_if_needed(t0 + Duration::from_secs(5)).await;
            assert_eq!(after.generation, 1);
            assert_ne!(after.view, before.view);
        });
    }

    #[cfg(feature = "compio")]
    #[test]
    fn async_reload_runs_off_executor_on_compio() {
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let t0 = Instant::now();
            let loader = SequenceLoader::new(vec![
                updated(snapshot_with_ns("1.1.1.1:53")),
                updated(snapshot_with_ns("8.8.4.4:53")),
            ]);
            let cfg =
                SystemConfig::from_loader(Arc::clone(&loader) as Arc<dyn SystemConfLoader>, t0)
                    .unwrap();
            let before = cfg.current();
            let after = cfg.reload_if_needed(t0 + Duration::from_secs(5)).await;
            assert_eq!(after.generation, 1);
            assert_ne!(after.view, before.view);
        });
    }

    #[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
    #[test]
    fn cancelling_polled_async_reload_future_clears_in_flight_flag() {
        struct GatedLoader {
            started_tx: Mutex<Option<std::sync::mpsc::Sender<()>>>,
            release_rx: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        }

        impl SystemConfLoader for GatedLoader {
            fn reload_if_changed(
                &self,
                prev_stamp: Option<&ReloadStamp>,
            ) -> Result<ReloadOutcome, AioductError> {
                if prev_stamp.is_none() {
                    return updated(snapshot_with_ns("1.1.1.1:53"));
                }
                if let Some(tx) = self.started_tx.lock().take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.release_rx.lock().take() {
                    let _ = rx.recv_timeout(Duration::from_secs(5));
                }
                updated(snapshot_with_ns("8.8.8.8:53"))
            }
        }

        let t0 = Instant::now();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let loader: Arc<dyn SystemConfLoader> = Arc::new(GatedLoader {
            started_tx: Mutex::new(Some(started_tx)),
            release_rx: Mutex::new(Some(release_rx)),
        });
        let cfg = SystemConfig::from_loader(loader, t0).unwrap();

        // Poll once so `begin_reload` marks `reload_in_flight = true` and queues
        // the `blocking::unblock` task.
        let mut fut = Box::pin(cfg.reload_if_needed(t0 + Duration::from_secs(5)));
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        assert!(matches!(
            std::future::Future::poll(fut.as_mut(), &mut cx),
            std::task::Poll::Pending
        ));
        assert!(cfg.state.lock().reload_in_flight);

        // Concurrent caller sees `reload_in_flight` and returns immediately.
        let concurrent = cfg.reload_sync_if_needed(t0 + Duration::from_secs(5));
        assert_eq!(concurrent.generation, 0);

        // Wait until the blocking worker enters the loader, then cancel the future.
        started_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("blocking reload worker should start");
        drop(fut);

        // Release the worker and wait for `InFlightGuard` to clear the flag.
        let _ = release_tx.send(());
        let deadline = Instant::now() + Duration::from_secs(5);
        while cfg.state.lock().reload_in_flight {
            assert!(Instant::now() < deadline, "reload_in_flight never cleared");
            std::thread::yield_now();
        }

        // Completed background refresh rotated the view and cleared in-flight state.
        let updated = cfg.current();
        assert_eq!(updated.generation, 1);
        assert_eq!(
            updated.snapshot.config.name_servers,
            vec![NameServer::udp("8.8.8.8:53".parse().unwrap())]
        );
    }

    #[test]
    fn lazy_initial_check_anchors_without_immediate_reload_then_reloads_after_interval() {
        let loader = SequenceLoader::new(vec![
            updated(snapshot_with_ns("1.1.1.1:53")),
            updated(snapshot_with_ns("8.8.8.8:53")),
        ]);

        let cfg = SystemConfig::from_loader_with_initial(
            Arc::clone(&loader) as Arc<dyn SystemConfLoader>,
            None,
        )
        .unwrap();
        assert_eq!(loader.call_count(), 1);

        // Even if the runtime clock is far ahead of wall-clock construction,
        // the first check anchors `last_checked` without triggering a reload.
        let t_first = Instant::now() + Duration::from_secs(60);
        let first = cfg.reload_sync_if_needed(t_first);
        assert_eq!(first.generation, 0);
        assert_eq!(loader.call_count(), 1);

        // Before `reload_interval` elapses from `t_first`, still no reload.
        let before = cfg.reload_sync_if_needed(t_first + Duration::from_secs(4));
        assert_eq!(before.generation, 0);
        assert_eq!(loader.call_count(), 1);

        // Once `reload_interval` (5s) elapses from `t_first`, reload runs.
        let after = cfg.reload_sync_if_needed(t_first + Duration::from_secs(5));
        assert_eq!(after.generation, 1);
        assert_eq!(loader.call_count(), 2);
    }

    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    #[test]
    fn from_system_smoke_loads_live_config() {
        let now = Instant::now();
        let cfg = SystemConfig::from_system().expect("from_system should load live OS config");
        let cur = cfg.current();
        assert_eq!(cur.generation, 0);
        // Immediate check anchors and does not rotate view.
        let again = cfg.reload_sync_if_needed(now + Duration::from_secs(1));
        assert_eq!(again.generation, 0);
        assert_eq!(again.view, cur.view);
    }
}
