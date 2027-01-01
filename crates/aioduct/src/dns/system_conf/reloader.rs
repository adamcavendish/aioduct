//! Lazy, rate-limited, async-safe system DNS configuration reloader with
//! [`EndpointView`] rotation on upstream topology changes.

#![forbid(unsafe_code)]

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;

use super::{ReloadOutcome, ReloadStamp, reload_system_conf_if_changed};
use crate::AioductError;
use crate::core::time::MonoTime;
pub(crate) use crate::dns::config::CurrentSystemConfig;
use crate::dns::config::SystemConfigSnapshot;
use crate::runtime::EndpointView;

/// Minimum allowed interval between automatic system DNS configuration checks.
pub(crate) const MIN_RELOAD_INTERVAL: Duration = Duration::from_secs(5);
/// Default interval between automatic system DNS configuration checks.
pub(crate) const DEFAULT_RELOAD_INTERVAL: Duration = MIN_RELOAD_INTERVAL;
/// Maximum staleness interval for actively watched `/etc/gai.conf` (`reload yes`)
/// prefix policy table changes per RFC 6724 §8.
const POLICY_RELOAD_INTERVAL: Duration = Duration::from_secs(1);

#[cfg(test)]
trait SystemConfLoader: Send + Sync + 'static {
    fn reload_if_changed(
        &self,
        prev_stamp: Option<&ReloadStamp>,
    ) -> Result<ReloadOutcome, AioductError>;
}

enum ConfLoader {
    Os,
    #[cfg(test)]
    Custom(Arc<dyn SystemConfLoader>),
}

impl ConfLoader {
    fn reload_if_changed(
        &self,
        prev_stamp: Option<&ReloadStamp>,
    ) -> Result<ReloadOutcome, AioductError> {
        match self {
            Self::Os => reload_system_conf_if_changed(prev_stamp),
            #[cfg(test)]
            Self::Custom(loader) => loader.reload_if_changed(prev_stamp),
        }
    }
}

struct SystemConfigState {
    snapshot: Arc<SystemConfigSnapshot>,
    view: EndpointView,
    generation: u64,
    last_checked: Option<MonoTime>,
    stamp: Option<ReloadStamp>,
    reload_in_flight: bool,
    reload_interval: Duration,
}

impl SystemConfigState {
    fn current(&self) -> CurrentSystemConfig {
        CurrentSystemConfig {
            snapshot: Arc::clone(&self.snapshot),
            view: self.view.clone(),
            generation: self.generation,
        }
    }

    fn apply_outcome(&mut self, now: MonoTime, outcome: Result<ReloadOutcome, AioductError>) {
        // Reloads are strictly single-flight, so stamping `now` unconditionally
        // tracks monotonic progress while also allowing a backward virtual-clock
        // step to re-anchor `last_checked` instead of thrashing on every lookup.
        self.last_checked = Some(now);
        match outcome {
            #[cfg(any(
                all(
                    unix,
                    not(target_os = "macos"),
                    not(target_os = "ios"),
                    not(target_os = "android")
                ),
                test
            ))]
            Ok(ReloadOutcome::Unchanged) => {}
            Err(_) => {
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
    config: Arc<DynamicSystemConfig>,
    active: bool,
}

impl InFlightGuard {
    fn new(config: Arc<DynamicSystemConfig>) -> Self {
        Self {
            config,
            active: true,
        }
    }

    fn finish_at(
        &mut self,
        now: MonoTime,
        outcome: Option<Result<ReloadOutcome, AioductError>>,
    ) -> CurrentSystemConfig {
        let mut guard = self.config.state.lock();
        if let Some(outcome) = outcome {
            guard.apply_outcome(now, outcome);
        }
        guard.reload_in_flight = false;
        self.active = false;
        guard.current()
    }

    #[cfg(test)]
    fn finish(
        mut self,
        now: MonoTime,
        outcome: Result<ReloadOutcome, AioductError>,
    ) -> CurrentSystemConfig {
        self.finish_at(now, Some(outcome))
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if self.active {
            let mut guard = self.config.state.lock();
            guard.reload_in_flight = false;
        }
    }
}

/// Transfers a completed off-executor reload and its [`InFlightGuard`] back to
/// the async caller while preserving single-flight protection on cancellation.
///
/// On normal completion, [`Self::finish`] stamps `last_checked` using the
/// caller's `now_fn()` on the async caller thread. If the async caller was
/// dropped or timed out while the OS call was blocked, dropping this value on
/// the worker thread applies the completed outcome at `started_at` (without
/// calling `now_fn()` off-thread) and clears `reload_in_flight` only once the
/// OS call has actually exited.
struct PendingReloadCompletion {
    guard: InFlightGuard,
    started_at: MonoTime,
    outcome: Option<Result<ReloadOutcome, AioductError>>,
}

impl PendingReloadCompletion {
    const fn new(
        guard: InFlightGuard,
        started_at: MonoTime,
        outcome: Result<ReloadOutcome, AioductError>,
    ) -> Self {
        Self {
            guard,
            started_at,
            outcome: Some(outcome),
        }
    }

    fn finish(mut self, completed_at: MonoTime) -> CurrentSystemConfig {
        self.guard.finish_at(completed_at, self.outcome.take())
    }
}

impl Drop for PendingReloadCompletion {
    fn drop(&mut self) {
        if let Some(outcome) = self.outcome.take() {
            let _ = self.guard.finish_at(self.started_at, Some(outcome));
        }
    }
}

enum ReloadAction {
    UseCurrent(CurrentSystemConfig),
    RunReload {
        prev_stamp: Option<ReloadStamp>,
        guard: InFlightGuard,
        started_at: MonoTime,
    },
}

/// Dynamically reloaded OS DNS configuration state behind a mutex.
pub(crate) struct DynamicSystemConfig {
    state: Mutex<SystemConfigState>,
    loader: ConfLoader,
}

impl DynamicSystemConfig {
    fn current(&self) -> CurrentSystemConfig {
        self.state.lock().current()
    }

    fn begin_reload(self: &Arc<Self>, now_fn: impl FnOnce() -> MonoTime) -> ReloadAction {
        let mut guard = self.state.lock();
        if guard.snapshot.config.options.no_reload || guard.reload_in_flight {
            return ReloadAction::UseCurrent(guard.current());
        }
        // Sample the clock while holding `self.state` so concurrent reload
        // completions establish strict happens-before ordering for
        // `checked_duration_since` (preventing false double-reloads under
        // multi-threaded preemption while still reloading on backward clock steps).
        let now = now_fn();
        let fast_policy_reload = guard
            .stamp
            .as_ref()
            .is_some_and(ReloadStamp::needs_fast_policy_reload);
        let Some(last_checked) = guard.last_checked else {
            if !fast_policy_reload {
                // Anchor lazily on the first runtime-clock check so constructors
                // stay runtime-independent and virtual clocks that already advanced
                // before construction do not trigger a spurious immediate reload.
                guard.last_checked = Some(now);
                return ReloadAction::UseCurrent(guard.current());
            }
            // RFC 6724 §8: when `/etc/gai.conf` explicitly enables `reload yes`,
            // an idle resolver's very first lookup must not serve a policy older
            // than 1 second, so run the lightweight stat check immediately
            // (stamping `last_checked` upon completion).
            guard.reload_in_flight = true;
            let prev_stamp = guard.stamp.clone();
            drop(guard);
            return ReloadAction::RunReload {
                prev_stamp,
                guard: InFlightGuard::new(Arc::clone(self)),
                started_at: now,
            };
        };
        //= references/rfc/rfc6724.txt#section-8
        //# In any case, if the implementation uses cached and possibly stale
        //# information in its implementation of destination address selection or
        //# if the ordering of a cached list of destination addresses is possibly
        //# stale, then it MUST ensure that the destination address ordering
        //# returned to the application is no more than one second out of date.
        let effective_interval = if fast_policy_reload {
            guard.reload_interval.min(POLICY_RELOAD_INTERVAL)
        } else {
            guard.reload_interval
        };
        if now
            .checked_duration_since(last_checked)
            .is_some_and(|elapsed| elapsed < effective_interval)
        {
            return ReloadAction::UseCurrent(guard.current());
        }
        guard.reload_in_flight = true;
        let prev_stamp = guard.stamp.clone();
        drop(guard);

        ReloadAction::RunReload {
            prev_stamp,
            guard: InFlightGuard::new(Arc::clone(self)),
            started_at: now,
        }
    }
}

/// Shared DNS configuration supporting both a completely lock-free static
/// configuration ([`Self::Static`]) and lazily reloaded OS DNS configuration
/// with automatic [`EndpointView`] rotation ([`Self::Dynamic`]).
#[derive(Clone)]
pub(crate) enum SystemConfig {
    /// Immutable, explicit DNS configuration (`DnsResolver::from_config`).
    ///
    /// Reading [`Self::current`] and awaiting [`Self::reload_if_needed`] are
    /// completely lock-free.
    Static(CurrentSystemConfig),
    /// OS-backed configuration with rate-limited off-executor reloading
    /// (`DnsResolver::from_system`).
    Dynamic(Arc<DynamicSystemConfig>),
}

impl fmt::Debug for SystemConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut dbg = f.debug_struct("SystemConfig");
        match self {
            Self::Static(current) => dbg
                .field("kind", &"Static")
                .field("generation", &current.generation)
                .field("snapshot", &current.snapshot)
                .finish(),
            Self::Dynamic(dynamic) => {
                let (reload_interval, current) = {
                    let guard = dynamic.state.lock();
                    (guard.reload_interval, guard.current())
                };
                dbg.field("kind", &"Dynamic")
                    .field("reload_interval", &reload_interval)
                    .field("generation", &current.generation)
                    .field("snapshot", &current.snapshot)
                    .finish()
            }
        }
    }
}

impl SystemConfig {
    /// Loads the current OS DNS configuration and returns a lazily reloadable
    /// [`SystemConfig`] whose reload interval anchors on the first runtime-clock
    /// check.
    pub(crate) fn from_system() -> Result<Self, AioductError> {
        Self::from_loader_with_initial(ConfLoader::Os, None)
    }

    /// Creates a lock-free, non-reloading [`SystemConfig`] backed by an
    /// explicit snapshot.
    pub(crate) fn from_snapshot(snapshot: SystemConfigSnapshot) -> Self {
        Self::Static(CurrentSystemConfig {
            snapshot: Arc::new(snapshot),
            view: EndpointView::new(),
            generation: 0,
        })
    }

    #[cfg(test)]
    fn from_loader(loader: Arc<dyn SystemConfLoader>, now: MonoTime) -> Result<Self, AioductError> {
        Self::from_loader_with_initial(ConfLoader::Custom(loader), Some(now))
    }

    #[cfg(all(test, feature = "dns"))]
    pub(crate) fn from_fn_loader_for_test<F>(loader: F) -> Result<Self, AioductError>
    where
        F: Fn(Option<&ReloadStamp>) -> Result<ReloadOutcome, AioductError> + Send + Sync + 'static,
    {
        struct FnLoader<F>(F);
        impl<F> SystemConfLoader for FnLoader<F>
        where
            F: Fn(Option<&ReloadStamp>) -> Result<ReloadOutcome, AioductError>
                + Send
                + Sync
                + 'static,
        {
            fn reload_if_changed(
                &self,
                prev_stamp: Option<&ReloadStamp>,
            ) -> Result<ReloadOutcome, AioductError> {
                (self.0)(prev_stamp)
            }
        }
        Self::from_loader_with_initial(ConfLoader::Custom(Arc::new(FnLoader(loader))), None)
    }

    fn from_loader_with_initial(
        loader: ConfLoader,
        last_checked: Option<MonoTime>,
    ) -> Result<Self, AioductError> {
        let (snapshot, stamp) = match loader.reload_if_changed(None)? {
            ReloadOutcome::Updated { snapshot, stamp } => (Arc::from(snapshot), Some(stamp)),
            #[cfg(any(
                all(
                    unix,
                    not(target_os = "macos"),
                    not(target_os = "ios"),
                    not(target_os = "android")
                ),
                test
            ))]
            ReloadOutcome::Unchanged => (Arc::new(SystemConfigSnapshot::default()), None),
        };
        Ok(Self::Dynamic(Arc::new(DynamicSystemConfig {
            state: Mutex::new(SystemConfigState {
                snapshot,
                view: EndpointView::new(),
                generation: 0,
                last_checked,
                stamp,
                reload_in_flight: false,
                reload_interval: DEFAULT_RELOAD_INTERVAL,
            }),
            loader,
        })))
    }

    /// Overrides the minimum interval between reload checks, clamping values
    /// below [`MIN_RELOAD_INTERVAL`] (5 seconds) up to [`MIN_RELOAD_INTERVAL`].
    #[cfg(test)]
    pub(crate) fn with_reload_interval(self, interval: Duration) -> Self {
        match self {
            Self::Static(current) => Self::Static(current),
            Self::Dynamic(shared) => {
                shared.state.lock().reload_interval = interval.max(MIN_RELOAD_INTERVAL);
                Self::Dynamic(shared)
            }
        }
    }

    /// Returns the effective reload interval (always `>= 5s`).
    #[cfg(test)]
    pub(crate) fn reload_interval(&self) -> Duration {
        match self {
            Self::Static(_) => DEFAULT_RELOAD_INTERVAL,
            Self::Dynamic(dynamic) => dynamic.state.lock().reload_interval,
        }
    }

    /// Returns the currently active configuration snapshot, view, and
    /// generation without performing any I/O.
    ///
    /// Completely lock-free for [`Self::Static`].
    pub(crate) fn current(&self) -> CurrentSystemConfig {
        match self {
            Self::Static(current) => current.clone(),
            Self::Dynamic(dynamic) => dynamic.current(),
        }
    }

    /// Synchronously reloads OS DNS configuration if `options.no_reload` is
    /// false, at least `reload_interval` has elapsed since the last check, and
    /// no other reload is already in flight.
    ///
    /// Intended for synchronous/blocking callers and unit tests; async
    /// executors must call [`Self::reload_if_needed`] instead so filesystem and
    /// OS calls never block an async worker thread.
    #[cfg(test)]
    pub(crate) fn reload_sync_if_needed(&self, now: MonoTime) -> CurrentSystemConfig {
        let Self::Dynamic(dynamic) = self else {
            return self.current();
        };
        match dynamic.begin_reload(|| now) {
            ReloadAction::UseCurrent(current) => current,
            ReloadAction::RunReload {
                prev_stamp,
                guard,
                started_at,
            } => {
                let outcome = dynamic.loader.reload_if_changed(prev_stamp.as_ref());
                guard.finish(started_at, outcome)
            }
        }
    }

    /// Asynchronously reloads OS DNS configuration off-executor if
    /// `options.no_reload` is false, reloading is enabled, at least
    /// `reload_interval` has elapsed, and no other reload is already in flight.
    ///
    /// Returns immediately with zero locking for [`Self::Static`]. For
    /// [`Self::Dynamic`], OS/filesystem I/O runs on `blocking::unblock` (or a
    /// dedicated fallback worker thread) while `now_fn` is called strictly on
    /// the async caller thread both when checking the interval and at reload
    /// completion time so `last_checked` reflects completion rather than start
    /// and thread-local runtime clocks (`FakeRuntime::now`, `TokioRuntime::now`)
    /// are never touched from background OS threads. [`InFlightGuard`] stays
    /// owned by the worker closure across cancellation so dropping or timing
    /// out a future mid-reload keeps `reload_in_flight = true` until the OS
    /// call actually exits (preventing unbounded thread growth), and
    /// [`PendingReloadCompletion::drop`] applies the completed outcome at
    /// `started_at` before clearing `reload_in_flight`.
    pub(crate) async fn reload_if_needed(
        &self,
        now_fn: impl Fn() -> MonoTime,
    ) -> CurrentSystemConfig {
        let Self::Dynamic(dynamic) = self else {
            return self.current();
        };
        match dynamic.begin_reload(&now_fn) {
            ReloadAction::UseCurrent(current) => current,
            ReloadAction::RunReload {
                prev_stamp,
                guard,
                started_at,
            } => {
                #[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
                {
                    let completion = blocking::unblock(move || {
                        let outcome = guard.config.loader.reload_if_changed(prev_stamp.as_ref());
                        PendingReloadCompletion::new(guard, started_at, outcome)
                    })
                    .await;
                    let completed_at = now_fn();
                    completion.finish(completed_at)
                }
                #[cfg(not(any(feature = "tokio", feature = "smol", feature = "compio")))]
                {
                    let (tx, rx) = futures_channel::oneshot::channel();
                    let spawn = std::thread::Builder::new()
                        .name("aioduct-dns-reload".to_owned())
                        .spawn(move || {
                            let outcome =
                                guard.config.loader.reload_if_changed(prev_stamp.as_ref());
                            let _ =
                                tx.send(PendingReloadCompletion::new(guard, started_at, outcome));
                        });
                    if spawn.is_err() {
                        // Failed spawn drops the closure owning `guard`, clearing
                        // `reload_in_flight`.
                        return dynamic.current();
                    }
                    match rx.await {
                        Ok(completion) => {
                            let completed_at = now_fn();
                            completion.finish(completed_at)
                        }
                        Err(_) => dynamic.current(),
                    }
                }
            }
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
        snap.config.name_servers = vec![NameServer::udp(addr.parse().unwrap()).unwrap()];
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
        let t0 = MonoTime::ZERO;
        let loader = SequenceLoader::new(vec![
            updated(snapshot_with_ns("1.1.1.1:53")),
            updated(snapshot_with_ns("8.8.8.8:53")),
        ]);

        let cfg = SystemConfig::from_loader(Arc::clone(&loader) as Arc<dyn SystemConfLoader>, t0)
            .unwrap()
            .with_reload_interval(Duration::from_secs(1));
        assert_eq!(cfg.reload_interval(), MIN_RELOAD_INTERVAL);
        let dbg = format!("{cfg:?}");
        assert!(dbg.contains("Dynamic"));
        assert!(dbg.contains("reload_interval"));
        assert_eq!(loader.call_count(), 1);

        let initial = cfg.current();
        assert_eq!(initial.generation, 0);

        // Before 5s elapses, no reload runs.
        let before = cfg.reload_sync_if_needed(t0.saturating_add(Duration::from_secs(4)));
        assert_eq!(loader.call_count(), 1);
        assert_eq!(before.generation, 0);
        assert_eq!(before.view, initial.view);

        // At 5s, reload runs and rotates EndpointView + increments generation.
        let after = cfg.reload_sync_if_needed(t0.saturating_add(Duration::from_secs(5)));
        assert_eq!(loader.call_count(), 2);
        assert_eq!(after.generation, 1);
        assert_ne!(after.view, initial.view);
        assert_eq!(
            after.snapshot.config.name_servers,
            vec![NameServer::udp("8.8.8.8:53".parse().unwrap()).unwrap()]
        );
    }

    #[test]
    fn rotates_endpoint_view_on_domain_route_change_only_not_hosts_or_options() {
        let t0 = MonoTime::ZERO;
        let base = snapshot_with_ns("1.1.1.1:53");

        let mut hosts_only = base.clone();
        hosts_only.hosts = HostsTable::parse("10.0.0.5 api.local");
        hosts_only.config.options.ndots = 5;

        let mut route_changed = hosts_only.clone();
        route_changed.config.domain_routes.push(DomainRoute {
            domain: "vpn.internal".to_owned(),
            name_servers: vec![NameServer::udp("10.53.0.1:53".parse().unwrap()).unwrap()],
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
        let after_hosts_update =
            cfg.reload_sync_if_needed(t0.saturating_add(Duration::from_secs(5)));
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
        let after_route_change =
            cfg.reload_sync_if_needed(t0.saturating_add(Duration::from_secs(10)));
        assert_eq!(after_route_change.generation, 1);
        assert_ne!(after_route_change.view, initial.view);
        assert_eq!(after_route_change.snapshot.config.domain_routes.len(), 1);
    }

    #[test]
    fn honors_no_reload_and_preserves_snapshot_on_transient_errors() {
        let t0 = MonoTime::ZERO;
        let mut no_reload_snap = snapshot_with_ns("1.1.1.1:53");
        no_reload_snap.config.options.no_reload = true;

        let loader = SequenceLoader::new(vec![
            updated(no_reload_snap),
            updated(snapshot_with_ns("9.9.9.9:53")),
        ]);
        let cfg = SystemConfig::from_loader(Arc::clone(&loader) as Arc<dyn SystemConfLoader>, t0)
            .unwrap();
        let after = cfg.reload_sync_if_needed(t0.saturating_add(Duration::from_secs(60)));
        assert_eq!(loader.call_count(), 1);
        assert_eq!(
            after.snapshot.config.name_servers,
            vec![NameServer::udp("1.1.1.1:53".parse().unwrap()).unwrap()]
        );

        // Transient reload errors keep prior snapshot and EndpointView intact.
        let err_loader = SequenceLoader::new(vec![
            updated(snapshot_with_ns("1.1.1.1:53")),
            Err(AioductError::Io(crate::error::IoError::new(
                std::io::ErrorKind::PermissionDenied,
                "transient read error",
            ))),
        ]);
        let err_cfg =
            SystemConfig::from_loader(Arc::clone(&err_loader) as Arc<dyn SystemConfLoader>, t0)
                .unwrap();
        let before = err_cfg.current();
        let after_err = err_cfg.reload_sync_if_needed(t0.saturating_add(Duration::from_secs(10)));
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
                let hosts = read_hosts_file_optional(&self.hosts);
                let snapshot = assemble_unix_snapshot(&resolv_text, hosts, None, None);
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
        let t0 = MonoTime::ZERO;
        let cfg = SystemConfig::from_loader(Arc::clone(&loader) as Arc<dyn SystemConfLoader>, t0)
            .unwrap();
        assert_eq!(loader.reads.load(Ordering::SeqCst), 1);

        // Unchanged metadata skips re-reading the files.
        let unchanged = cfg.reload_sync_if_needed(t0.saturating_add(Duration::from_secs(5)));
        assert_eq!(loader.reads.load(Ordering::SeqCst), 1);
        assert_eq!(unchanged.generation, 0);

        // Atomic write-temp + rename with same byte length changes inode on Unix
        // (and size/mtime if different) and rotates EndpointView.
        let tmp_resolv = dir.path().join("resolv.conf.tmp");
        fs::write(&tmp_resolv, "nameserver 8.8.8.8\n").unwrap();
        fs::rename(&tmp_resolv, &resolv).unwrap();

        let updated = cfg.reload_sync_if_needed(t0.saturating_add(Duration::from_secs(10)));
        assert_eq!(loader.reads.load(Ordering::SeqCst), 2);
        assert_eq!(updated.generation, 1);
        assert_ne!(updated.view, unchanged.view);
        assert_eq!(
            updated.snapshot.config.name_servers,
            vec![NameServer::udp("8.8.8.8:53".parse().unwrap()).unwrap()]
        );
    }

    #[test]
    fn from_snapshot_is_lock_free_static_and_formats_debug() {
        let snap = SystemConfigSnapshot {
            config: DnsConfig {
                name_servers: vec![NameServer::udp("9.9.9.9:53".parse().unwrap()).unwrap()],
                ..DnsConfig::default()
            },
            ..SystemConfigSnapshot::default()
        };
        let t0 = MonoTime::ZERO;
        let cfg =
            SystemConfig::from_snapshot(snap.clone()).with_reload_interval(Duration::from_secs(1));
        assert!(matches!(cfg, SystemConfig::Static(_)));
        assert_eq!(cfg.reload_interval(), DEFAULT_RELOAD_INTERVAL);
        let initial = cfg.current();
        let after = cfg.reload_sync_if_needed(t0.saturating_add(Duration::from_secs(60)));
        assert_eq!(after.generation, 0);
        assert_eq!(after.view, initial.view);
        assert_eq!(*after.snapshot, snap);
        assert!(format!("{cfg:?}").contains("Static"));

        // `reload_if_needed` on Static completes immediately on the first poll
        // without touching any mutex or invoking `now_fn`.
        let mut fut = std::pin::pin!(cfg.reload_if_needed(|| {
            panic!("Static reload_if_needed must not invoke clock or reloader")
        }));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match std::future::Future::poll(fut.as_mut(), &mut cx) {
            std::task::Poll::Ready(ready) => {
                assert_eq!(ready.generation, 0);
                assert_eq!(ready.view, initial.view);
                assert_eq!(*ready.snapshot, snap);
            }
            std::task::Poll::Pending => panic!("Static reload_if_needed must complete immediately"),
        }
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn async_reload_runs_off_executor_and_rotates_view_on_tokio() {
        let t0 = MonoTime::ZERO;
        let loader = SequenceLoader::new(vec![
            updated(snapshot_with_ns("1.1.1.1:53")),
            updated(snapshot_with_ns("10.0.0.53:53")),
        ]);
        let cfg = SystemConfig::from_loader(Arc::clone(&loader) as Arc<dyn SystemConfLoader>, t0)
            .unwrap();
        let before = cfg.current();
        let after = cfg
            .reload_if_needed(|| t0.saturating_add(Duration::from_secs(5)))
            .await;
        assert_eq!(after.generation, 1);
        assert_ne!(after.view, before.view);
        assert_eq!(
            after.snapshot.config.name_servers,
            vec![NameServer::udp("10.0.0.53:53".parse().unwrap()).unwrap()]
        );
    }

    #[cfg(feature = "smol")]
    #[test]
    fn async_reload_runs_off_executor_on_smol() {
        smol::block_on(async {
            let t0 = MonoTime::ZERO;
            let loader = SequenceLoader::new(vec![
                updated(snapshot_with_ns("1.1.1.1:53")),
                updated(snapshot_with_ns("9.9.9.9:53")),
            ]);
            let cfg =
                SystemConfig::from_loader(Arc::clone(&loader) as Arc<dyn SystemConfLoader>, t0)
                    .unwrap();
            let before = cfg.current();
            let after = cfg
                .reload_if_needed(|| t0.saturating_add(Duration::from_secs(5)))
                .await;
            assert_eq!(after.generation, 1);
            assert_ne!(after.view, before.view);
        });
    }

    #[cfg(feature = "compio")]
    #[test]
    fn async_reload_runs_off_executor_on_compio() {
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let t0 = MonoTime::ZERO;
            let loader = SequenceLoader::new(vec![
                updated(snapshot_with_ns("1.1.1.1:53")),
                updated(snapshot_with_ns("8.8.4.4:53")),
            ]);
            let cfg =
                SystemConfig::from_loader(Arc::clone(&loader) as Arc<dyn SystemConfLoader>, t0)
                    .unwrap();
            let before = cfg.current();
            let after = cfg
                .reload_if_needed(|| t0.saturating_add(Duration::from_secs(5)))
                .await;
            assert_eq!(after.generation, 1);
            assert_ne!(after.view, before.view);
        });
    }

    #[test]
    fn slow_reload_stamps_completion_time_and_dropping_future_clears_in_flight() {
        use std::time::Instant;

        use crate::core::time::Timeline;
        use crate::runtime::RuntimeCompletion;
        use crate::runtime::fake::FakeRuntime;

        struct GatedLoader {
            calls: AtomicUsize,
            started_tx: Mutex<Option<std::sync::mpsc::Sender<()>>>,
            release_rx: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        }

        impl SystemConfLoader for GatedLoader {
            fn reload_if_changed(
                &self,
                prev_stamp: Option<&ReloadStamp>,
            ) -> Result<ReloadOutcome, AioductError> {
                let call = self.calls.fetch_add(1, Ordering::SeqCst);
                if prev_stamp.is_none() {
                    return updated(snapshot_with_ns("1.1.1.1:53"));
                }
                if let Some(tx) = self.started_tx.lock().take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.release_rx.lock().take() {
                    let _ = rx.recv_timeout(Duration::from_secs(5));
                }
                if call == 1 {
                    updated(snapshot_with_ns("8.8.8.8:53"))
                } else {
                    updated(snapshot_with_ns("9.9.9.9:53"))
                }
            }
        }

        // 1. Slow reload stamps `last_checked` at COMPLETION time on the caller's
        //    `FakeRuntime` thread (never touching thread-local `FakeRuntime::now`
        //    on the OS reload worker thread).
        FakeRuntime::enter(|rt| {
            let timeline = Timeline::new(FakeRuntime::now());
            let now_mono = || timeline.at(FakeRuntime::now());
            let t0 = now_mono();
            let (started_tx, started_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let loader = Arc::new(GatedLoader {
                calls: AtomicUsize::new(0),
                started_tx: Mutex::new(Some(started_tx)),
                release_rx: Mutex::new(Some(release_rx)),
            });
            let cfg =
                SystemConfig::from_loader(Arc::clone(&loader) as Arc<dyn SystemConfLoader>, t0)
                    .unwrap();
            let SystemConfig::Dynamic(ref dynamic) = cfg else {
                panic!("expected Dynamic SystemConfig");
            };

            // Advance 5s to start reload at `t0 + 5s`.
            rt.advance(Duration::from_secs(5));
            let mut fut = std::pin::pin!(cfg.reload_if_needed(now_mono));
            let waker = std::task::Waker::noop();
            let mut cx = std::task::Context::from_waker(waker);
            assert!(matches!(
                std::future::Future::poll(fut.as_mut(), &mut cx),
                std::task::Poll::Pending
            ));
            assert!(dynamic.state.lock().reload_in_flight);

            // Wait until the OS worker enters the loader, then advance virtual
            // clock by +3s (to `t0 + 8s`) WHILE the reload is in flight.
            started_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("blocking reload worker should start");
            rt.advance(Duration::from_secs(3));
            let completed_at = now_mono();
            assert_eq!(completed_at, t0.saturating_add(Duration::from_secs(8)));

            // Release the worker and poll `fut` to completion on the FakeRuntime thread.
            let _ = release_tx.send(());
            let wall_deadline = Instant::now() + Duration::from_secs(5);
            let refreshed = loop {
                if let std::task::Poll::Ready(res) =
                    std::future::Future::poll(fut.as_mut(), &mut cx)
                {
                    break res;
                }
                assert!(
                    Instant::now() < wall_deadline,
                    "slow reload future never completed"
                );
                std::thread::yield_now();
            };

            assert_eq!(refreshed.generation, 1);
            assert_eq!(
                refreshed.snapshot.config.name_servers,
                vec![NameServer::udp("8.8.8.8:53".parse().unwrap()).unwrap()]
            );
            assert!(!dynamic.state.lock().reload_in_flight);
            assert_eq!(dynamic.state.lock().last_checked, Some(completed_at));
            assert_eq!(loader.calls.load(Ordering::SeqCst), 2);

            // At `t0 + 10s` (+5s after start, but only +2s after completion),
            // reload MUST NOT run yet.
            rt.advance(Duration::from_secs(2));
            let still_fresh = cfg.reload_sync_if_needed(now_mono());
            assert_eq!(loader.calls.load(Ordering::SeqCst), 2);
            assert_eq!(still_fresh.generation, 1);

            // At `t0 + 12s` (+4s after completion), still within reload_interval.
            rt.advance(Duration::from_secs(2));
            let still_fresh2 = cfg.reload_sync_if_needed(now_mono());
            assert_eq!(loader.calls.load(Ordering::SeqCst), 2);
            assert_eq!(still_fresh2.generation, 1);

            // At `t0 + 13s` (+5s after completion), next reload fires!
            rt.advance(Duration::from_secs(1));
            let next_reload = cfg.reload_sync_if_needed(now_mono());
            assert_eq!(loader.calls.load(Ordering::SeqCst), 3);
            assert_eq!(next_reload.generation, 2);
            assert_eq!(
                next_reload.snapshot.config.name_servers,
                vec![NameServer::udp("9.9.9.9:53".parse().unwrap()).unwrap()]
            );
        });

        // 2. Dropping a polled in-flight async reload future while the OS worker
        //    is still blocked keeps `reload_in_flight = true` (preventing
        //    unbounded concurrent spawns on timeout), then applies the outcome
        //    at `started_at` (never calling `FakeRuntime::now()` off-thread) and
        //    clears `reload_in_flight` once the OS call actually exits.
        FakeRuntime::enter(|rt| {
            let timeline = Timeline::new(FakeRuntime::now());
            let now_mono = || timeline.at(FakeRuntime::now());
            let t0 = now_mono();
            let (started_tx, started_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let loader = Arc::new(GatedLoader {
                calls: AtomicUsize::new(0),
                started_tx: Mutex::new(Some(started_tx)),
                release_rx: Mutex::new(Some(release_rx)),
            });
            let cfg =
                SystemConfig::from_loader(Arc::clone(&loader) as Arc<dyn SystemConfLoader>, t0)
                    .unwrap();
            let SystemConfig::Dynamic(ref dynamic) = cfg else {
                panic!("expected Dynamic SystemConfig");
            };

            rt.advance(Duration::from_secs(5));
            let started_at = now_mono();
            let mut fut = Box::pin(cfg.reload_if_needed(now_mono));
            let waker = std::task::Waker::noop();
            let mut cx = std::task::Context::from_waker(waker);
            assert!(matches!(
                std::future::Future::poll(fut.as_mut(), &mut cx),
                std::task::Poll::Pending
            ));
            assert!(dynamic.state.lock().reload_in_flight);

            started_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("blocking reload worker should start");

            // Drop the timed-out/cancelled future while the OS call is still blocked.
            drop(fut);
            assert!(
                dynamic.state.lock().reload_in_flight,
                "single-flight flag must stay true while OS worker is still blocked"
            );

            // A second concurrent reload call (async or sync) must NOT spawn a
            // second OS call while the first worker is still blocked.
            let mut second_fut = std::pin::pin!(cfg.reload_if_needed(now_mono));
            match std::future::Future::poll(second_fut.as_mut(), &mut cx) {
                std::task::Poll::Ready(current) => assert_eq!(current.generation, 0),
                std::task::Poll::Pending => {
                    panic!("concurrent caller must return current snapshot immediately")
                }
            }
            assert_eq!(loader.calls.load(Ordering::SeqCst), 2);

            // Advance virtual clock while still blocked, then unblock worker.
            rt.advance(Duration::from_secs(2));
            let _ = release_tx.send(());

            // Wait until the worker drops `PendingReloadCompletion`, applying
            // the completed reload at `started_at` and clearing `reload_in_flight`.
            let wall_deadline = Instant::now() + Duration::from_secs(5);
            while dynamic.state.lock().reload_in_flight {
                assert!(
                    Instant::now() < wall_deadline,
                    "reload_in_flight never cleared after worker exited"
                );
                std::thread::yield_now();
            }

            let applied = cfg.current();
            assert_eq!(applied.generation, 1);
            assert_eq!(
                applied.snapshot.config.name_servers,
                vec![NameServer::udp("8.8.8.8:53".parse().unwrap()).unwrap()]
            );
            assert_eq!(dynamic.state.lock().last_checked, Some(started_at));
            assert_eq!(loader.calls.load(Ordering::SeqCst), 2);

            // Before `reload_interval` elapses from `started_at`, no new reload runs.
            let still_fresh =
                cfg.reload_sync_if_needed(started_at.saturating_add(Duration::from_secs(4)));
            assert_eq!(still_fresh.generation, 1);
            assert_eq!(loader.calls.load(Ordering::SeqCst), 2);

            // Once `reload_interval` elapses from `started_at`, next reload succeeds.
            let next = cfg.reload_sync_if_needed(started_at.saturating_add(Duration::from_secs(5)));
            assert_eq!(next.generation, 2);
            assert_eq!(
                next.snapshot.config.name_servers,
                vec![NameServer::udp("9.9.9.9:53".parse().unwrap()).unwrap()]
            );

            // 3. Dropping an active `InFlightGuard` directly (simulating pre-start
            //    cancellation, thread-spawn failure, or worker unwind) always clears
            //    `reload_in_flight`.
            dynamic.state.lock().reload_in_flight = true;
            let guard = InFlightGuard::new(Arc::clone(dynamic));
            drop(guard);
            assert!(!dynamic.state.lock().reload_in_flight);
        });
    }

    #[test]
    fn lazy_initial_check_anchors_without_immediate_reload_then_reloads_after_interval() {
        let loader = SequenceLoader::new(vec![
            updated(snapshot_with_ns("1.1.1.1:53")),
            updated(snapshot_with_ns("8.8.8.8:53")),
        ]);

        let cfg = SystemConfig::from_loader_with_initial(
            ConfLoader::Custom(Arc::clone(&loader) as Arc<dyn SystemConfLoader>),
            None,
        )
        .unwrap();
        assert_eq!(loader.call_count(), 1);

        // Even if the runtime clock is far ahead of epoch 0,
        // the first check anchors `last_checked` without triggering a reload.
        let t_first = MonoTime::ZERO.saturating_add(Duration::from_secs(60));
        let first = cfg.reload_sync_if_needed(t_first);
        assert_eq!(first.generation, 0);
        assert_eq!(loader.call_count(), 1);

        // Before `reload_interval` elapses from `t_first`, still no reload.
        let before = cfg.reload_sync_if_needed(t_first.saturating_add(Duration::from_secs(4)));
        assert_eq!(before.generation, 0);
        assert_eq!(loader.call_count(), 1);

        // Once `reload_interval` (5s) elapses from `t_first`, reload runs.
        let after = cfg.reload_sync_if_needed(t_first.saturating_add(Duration::from_secs(5)));
        assert_eq!(after.generation, 1);
        assert_eq!(loader.call_count(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn gai_conf_reload_updates_policy_without_rotating_view_and_preserves_prior_on_error() {
        use std::os::unix::fs::PermissionsExt;

        struct UnixFilesLoader {
            resolv: PathBuf,
            hosts: PathBuf,
            nsswitch: PathBuf,
            gai_conf: PathBuf,
        }

        impl SystemConfLoader for UnixFilesLoader {
            fn reload_if_changed(
                &self,
                prev_stamp: Option<&ReloadStamp>,
            ) -> Result<ReloadOutcome, AioductError> {
                crate::dns::system_conf::unix::reload_unix_from_paths_if_changed(
                    &self.resolv,
                    &self.hosts,
                    &self.nsswitch,
                    &self.gai_conf,
                    prev_stamp,
                )
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let resolv = dir.path().join("resolv.conf");
        let hosts = dir.path().join("hosts");
        let nsswitch = dir.path().join("nsswitch.conf");
        let gai_conf = dir.path().join("gai.conf");
        fs::write(&resolv, "nameserver 192.0.2.53\n").unwrap();
        fs::write(&hosts, "127.0.0.1 localhost\n").unwrap();
        fs::write(&gai_conf, "reload yes\nprecedence ::ffff:0:0/96 100\n").unwrap();

        let loader = Arc::new(UnixFilesLoader {
            resolv: resolv.clone(),
            hosts,
            nsswitch,
            gai_conf: gai_conf.clone(),
        });
        let t0 = MonoTime::ZERO;
        let cfg = SystemConfig::from_loader(loader as Arc<dyn SystemConfLoader>, t0).unwrap();
        let initial = cfg.current();
        assert_eq!(initial.generation, 0);
        assert_eq!(
            initial
                .snapshot
                .config
                .address_selection_policy()
                .precedence("198.51.100.1".parse().unwrap()),
            100
        );

        // Editing gai.conf (`reload yes`) updates the policy within RFC 6724 §8's
        // 1-second bound WITHOUT rotating EndpointView or bumping generation.
        let gai_tmp = dir.path().join("gai.conf.tmp");
        fs::write(&gai_tmp, "reload yes\nprecedence ::ffff:0:0/96 15\n").unwrap();
        fs::rename(&gai_tmp, &gai_conf).unwrap();

        let updated = cfg.reload_sync_if_needed(t0.saturating_add(Duration::from_secs(1)));
        assert_eq!(updated.generation, 0);
        assert_eq!(updated.view, initial.view);
        assert_eq!(
            updated
                .snapshot
                .config
                .address_selection_policy()
                .precedence("198.51.100.1".parse().unwrap()),
            15
        );

        // Transient PermissionDenied on gai.conf preserves the prior confirmed
        // policy WITHOUT blocking a simultaneous resolv.conf reload.
        let mut perms = fs::metadata(&gai_conf).unwrap().permissions();
        perms.set_mode(0o000);
        fs::set_permissions(&gai_conf, perms).unwrap();
        let resolv_tmp = dir.path().join("resolv.conf.tmp");
        fs::write(&resolv_tmp, "nameserver 192.0.2.99\n").unwrap();
        fs::rename(&resolv_tmp, &resolv).unwrap();
        if fs::read(&gai_conf).is_err() {
            let after_err = cfg.reload_sync_if_needed(t0.saturating_add(Duration::from_secs(2)));
            assert_eq!(after_err.generation, 1);
            assert_ne!(after_err.view, initial.view);
            assert_eq!(
                after_err.snapshot.config.name_servers()[0].addr(),
                "192.0.2.99:53".parse().unwrap()
            );
            assert_eq!(
                after_err
                    .snapshot
                    .config
                    .address_selection_policy()
                    .precedence("198.51.100.1".parse().unwrap()),
                15
            );
        }
        let mut restore = fs::metadata(&gai_conf).unwrap().permissions();
        restore.set_mode(0o644);
        fs::set_permissions(&gai_conf, restore).unwrap();

        // Idle resolver constructed with `last_checked: None` (like `from_system()`)
        // checks `reload yes` `/etc/gai.conf` immediately on its very first lookup
        // (satisfying RFC 6724 §8's 1-second staleness bound even after long idle).
        fs::write(&gai_conf, "reload yes\nprecedence ::ffff:0:0/96 100\n").unwrap();
        let idle_loader = Arc::new(UnixFilesLoader {
            resolv,
            hosts: dir.path().join("hosts"),
            nsswitch: dir.path().join("nsswitch.conf"),
            gai_conf: gai_conf.clone(),
        });
        let idle_cfg = SystemConfig::from_loader_with_initial(
            ConfLoader::Custom(idle_loader as Arc<dyn SystemConfLoader>),
            None,
        )
        .unwrap();
        assert_eq!(
            idle_cfg
                .current()
                .snapshot
                .config
                .address_selection_policy()
                .precedence("198.51.100.1".parse().unwrap()),
            100
        );
        let gai_idle_tmp = dir.path().join("gai.conf.idle");
        fs::write(&gai_idle_tmp, "reload yes\nprecedence ::ffff:0:0/96 42\n").unwrap();
        fs::rename(&gai_idle_tmp, &gai_conf).unwrap();

        let first_lookup =
            idle_cfg.reload_sync_if_needed(t0.saturating_add(Duration::from_secs(60)));
        assert_eq!(
            first_lookup
                .snapshot
                .config
                .address_selection_policy()
                .precedence("198.51.100.1".parse().unwrap()),
            42,
            "first lookup on idle resolver with reload yes must pick up gai.conf immediately"
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    #[test]
    fn from_system_smoke_loads_live_config() {
        let now = MonoTime::ZERO;
        let cfg = SystemConfig::from_system().expect("from_system should load live OS config");
        let cur = cfg.current();
        assert_eq!(cur.generation, 0);
        // Immediate check anchors and does not rotate view.
        let again = cfg.reload_sync_if_needed(now.saturating_add(Duration::from_secs(1)));
        assert_eq!(again.generation, 0);
        assert_eq!(again.view, cur.view);
    }

    #[test]
    fn backward_clock_step_reloads_once_and_reanchors_throttle() {
        let t_future = MonoTime::ZERO.saturating_add(Duration::from_secs(60));
        let t_back = MonoTime::ZERO.saturating_add(Duration::from_secs(10));
        let loader = SequenceLoader::new(vec![
            updated(snapshot_with_ns("1.1.1.1:53")),
            updated(snapshot_with_ns("8.8.8.8:53")),
            updated(snapshot_with_ns("9.9.9.9:53")),
        ]);
        let cfg =
            SystemConfig::from_loader(Arc::clone(&loader) as Arc<dyn SystemConfLoader>, t_future)
                .unwrap();
        assert_eq!(loader.call_count(), 1);

        // Stepping backwards below `last_checked` must trigger a reload and
        // re-anchor `last_checked` at `t_back` (never suppressing reloads or
        // thrashing on subsequent checks inside the throttle interval).
        let reloaded = cfg.reload_sync_if_needed(t_back);
        assert_eq!(loader.call_count(), 2);
        assert_eq!(reloaded.generation, 1);

        let throttled = cfg.reload_sync_if_needed(t_back.saturating_add(Duration::from_secs(4)));
        assert_eq!(loader.call_count(), 2);
        assert_eq!(throttled.generation, 1);

        let after_interval =
            cfg.reload_sync_if_needed(t_back.saturating_add(Duration::from_secs(5)));
        assert_eq!(loader.call_count(), 3);
        assert_eq!(after_interval.generation, 2);
    }
}
