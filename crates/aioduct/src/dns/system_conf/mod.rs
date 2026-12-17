//! Cross-platform OS DNS configuration parsers, native loaders, and lazy
//! async-safe reloading.

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness;
#[cfg(any(target_os = "macos", test, feature = "__fuzz"))]
pub(crate) mod macos_resolver;
#[cfg(any(
    all(
        unix,
        not(target_os = "macos"),
        not(target_os = "ios"),
        not(target_os = "android")
    ),
    test,
    feature = "__fuzz"
))]
pub(crate) mod nsswitch;
#[cfg(any(
    all(unix, not(target_os = "ios"), not(target_os = "android")),
    test,
    feature = "__fuzz"
))]
pub(crate) mod resolv_conf;
#[cfg(any(
    all(target_os = "windows", feature = "dns"),
    all(test, not(target_arch = "wasm32"))
))]
pub(crate) mod windows_ffi;
#[cfg(any(target_os = "windows", test, feature = "__fuzz"))]
pub(crate) mod windows_parse;

#[cfg(all(not(target_arch = "wasm32"), any(feature = "dns", test)))]
pub(crate) mod reloader;

#[cfg(all(
    unix,
    not(target_os = "macos"),
    not(target_os = "ios"),
    not(target_os = "android"),
    any(feature = "dns", test)
))]
mod unix;

#[cfg(all(target_os = "macos", any(feature = "dns", test)))]
mod macos;

#[cfg(all(target_os = "windows", any(feature = "dns", test)))]
mod windows;

#[cfg(all(
    not(target_arch = "wasm32"),
    any(
        all(
            any(
                all(unix, not(target_os = "ios"), not(target_os = "android")),
                target_os = "windows"
            ),
            feature = "dns"
        ),
        test
    )
))]
use std::fs;
#[cfg(all(
    not(target_arch = "wasm32"),
    any(
        all(
            any(
                all(unix, not(target_os = "ios"), not(target_os = "android")),
                target_os = "windows"
            ),
            feature = "dns"
        ),
        test
    )
))]
use std::io;
#[cfg(all(
    not(target_arch = "wasm32"),
    any(
        all(
            any(
                all(unix, not(target_os = "ios"), not(target_os = "android")),
                target_os = "windows"
            ),
            feature = "dns"
        ),
        test
    )
))]
use std::path::Path;
#[cfg(all(
    not(target_arch = "wasm32"),
    any(
        all(
            unix,
            not(target_os = "macos"),
            not(target_os = "ios"),
            not(target_os = "android"),
            feature = "dns"
        ),
        test
    )
))]
use std::time::SystemTime;

#[cfg(any(
    all(
        unix,
        not(target_os = "macos"),
        not(target_os = "ios"),
        not(target_os = "android")
    ),
    test,
    feature = "__fuzz"
))]
use self::nsswitch::parse_nsswitch_hosts;
#[cfg(any(
    all(
        unix,
        not(target_os = "macos"),
        not(target_os = "ios"),
        not(target_os = "android")
    ),
    test,
    feature = "__fuzz"
))]
use self::resolv_conf::{is_systemd_resolved_stub_addr, parse_resolv_conf};
#[cfg(all(not(target_arch = "wasm32"), any(feature = "dns", test)))]
use crate::AioductError;
#[cfg(any(
    all(not(target_arch = "wasm32"), feature = "dns"),
    test,
    feature = "__fuzz"
))]
use crate::dns::config::SystemConfigSnapshot;
#[cfg(any(
    all(
        unix,
        not(target_os = "macos"),
        not(target_os = "ios"),
        not(target_os = "android")
    ),
    test,
    feature = "__fuzz"
))]
use crate::dns::config::{DnsConfig, UnhandledOsPolicy};
#[cfg(any(
    all(
        not(target_arch = "wasm32"),
        any(
            all(unix, not(target_os = "ios"), not(target_os = "android")),
            target_os = "windows"
        ),
        feature = "dns"
    ),
    test,
    feature = "__fuzz"
))]
use crate::dns::hosts::HostsTable;

/// File metadata snapshot used for fast change detection before re-reading OS
/// configuration files.
#[cfg(all(
    not(target_arch = "wasm32"),
    any(
        all(
            unix,
            not(target_os = "macos"),
            not(target_os = "ios"),
            not(target_os = "android"),
            feature = "dns"
        ),
        test
    )
))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileStamp {
    /// Last modification timestamp when supported by the filesystem.
    pub(crate) modified: Option<SystemTime>,
    /// File byte length.
    pub(crate) len: u64,
    /// Unix device ID (detects atomic temp-file + `rename` replacements).
    #[cfg(unix)]
    pub(crate) dev: u64,
    /// Unix inode number (detects atomic temp-file + `rename` replacements).
    #[cfg(unix)]
    pub(crate) ino: u64,
}

#[cfg(all(
    not(target_arch = "wasm32"),
    any(
        all(
            unix,
            not(target_os = "macos"),
            not(target_os = "ios"),
            not(target_os = "android"),
            feature = "dns"
        ),
        test
    )
))]
impl FileStamp {
    /// Captures metadata for `path`, returning `None` if `path` cannot be
    /// stated.
    pub(crate) fn from_path(path: &Path) -> Option<Self> {
        let meta = fs::metadata(path).ok()?;
        #[cfg(unix)]
        let (dev, ino) = (
            std::os::unix::fs::MetadataExt::dev(&meta),
            std::os::unix::fs::MetadataExt::ino(&meta),
        );
        Some(Self {
            modified: meta.modified().ok(),
            len: meta.len(),
            #[cfg(unix)]
            dev,
            #[cfg(unix)]
            ino,
        })
    }
}

/// Change-detection token produced by a system configuration loader.
#[cfg(all(not(target_arch = "wasm32"), any(feature = "dns", test)))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ReloadStamp {
    /// Watched file metadata snapshots (used on Unix).
    #[cfg(any(
        all(
            unix,
            not(target_os = "macos"),
            not(target_os = "ios"),
            not(target_os = "android")
        ),
        test
    ))]
    Files(Vec<Option<FileStamp>>),
    /// Platform queries dynamic OS APIs directly whenever the reload interval
    /// elapses (used on macOS and Windows).
    #[cfg(any(target_os = "macos", target_os = "windows", test))]
    AlwaysRefresh,
}

/// Result of checking whether system DNS configuration changed.
#[cfg(all(not(target_arch = "wasm32"), any(feature = "dns", test)))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ReloadOutcome {
    /// Watched configuration files were unchanged; caller retains current state.
    Unchanged,
    /// Configuration was reloaded with an updated stamp.
    Updated {
        /// Freshly loaded configuration snapshot.
        snapshot: Box<SystemConfigSnapshot>,
        /// Updated change-detection stamp for subsequent checks.
        stamp: ReloadStamp,
    },
}

/// Assembles a [`SystemConfigSnapshot`] from parsed Unix `resolv.conf`,
/// `hosts`, and optional `nsswitch.conf` contents.
#[cfg(any(
    all(
        unix,
        not(target_os = "macos"),
        not(target_os = "ios"),
        not(target_os = "android")
    ),
    test,
    feature = "__fuzz"
))]
pub(crate) fn assemble_unix_snapshot(
    resolv_input: &str,
    hosts: HostsTable,
    nsswitch_input: Option<&str>,
) -> SystemConfigSnapshot {
    let parsed_resolv = parse_resolv_conf(resolv_input);
    let mut options = parsed_resolv.options;
    let mut unhandled_policy = UnhandledOsPolicy::default();

    for unknown in parsed_resolv.unknown_lookup_sources {
        if !unhandled_policy.nss_unknown_modules.contains(&unknown) {
            unhandled_policy.nss_unknown_modules.push(unknown);
        }
    }

    if let Some(nss_text) = nsswitch_input
        && let Some(parsed_nss) = parse_nsswitch_hosts(nss_text)
    {
        if parsed_resolv.explicit_lookup_order.is_none() && !parsed_nss.lookup_order.is_empty() {
            options.lookup_order = parsed_nss.lookup_order;
        }
        unhandled_policy.systemd_resolved_nss = parsed_nss.systemd_resolved;
        for module in parsed_nss.unknown_modules {
            if !unhandled_policy.nss_unknown_modules.contains(&module) {
                unhandled_policy.nss_unknown_modules.push(module);
            }
        }
        unhandled_policy
            .notes
            .extend(parsed_nss.unhandled_action_notes);
    }

    unhandled_policy.systemd_resolved_stub = parsed_resolv
        .name_servers
        .iter()
        .any(|ns| is_systemd_resolved_stub_addr(ns.addr));

    let config = DnsConfig {
        name_servers: parsed_resolv.name_servers,
        search: parsed_resolv.search,
        domain_routes: Vec::new(),
        options,
        ..DnsConfig::default()
    };

    SystemConfigSnapshot {
        config,
        hosts,
        unhandled_policy,
    }
}

/// Reads an optional system `hosts` file. A missing file produces an empty
/// [`HostsTable`] without a diagnostic note; other I/O errors return an empty
/// table plus a diagnostic note.
#[cfg(all(
    not(target_arch = "wasm32"),
    any(
        all(
            any(
                all(unix, not(target_os = "ios"), not(target_os = "android")),
                target_os = "windows"
            ),
            feature = "dns"
        ),
        test
    )
))]
pub(crate) fn read_hosts_file_optional(path: &Path) -> (HostsTable, Option<String>) {
    match fs::read(path) {
        Ok(bytes) => (HostsTable::parse_lossy(&bytes), None),
        Err(err) if err.kind() == io::ErrorKind::NotFound => (HostsTable::default(), None),
        Err(err) => (
            HostsTable::default(),
            Some(format!("failed to read {}: {err}", path.display())),
        ),
    }
}

/// Loads a one-shot snapshot of the current operating system's DNS
/// configuration, hosts table, and unhandled-policy indicators.
///
/// # Errors
///
/// Returns [`AioductError::Unsupported`] on operating systems without a native
/// configuration reader (such as Android and iOS), or [`AioductError::Io`] if
/// reading required OS configuration fails.
#[cfg(all(not(target_arch = "wasm32"), any(feature = "dns", test)))]
pub(crate) fn load_system_conf() -> Result<SystemConfigSnapshot, AioductError> {
    #[cfg(all(
        unix,
        not(target_os = "macos"),
        not(target_os = "ios"),
        not(target_os = "android")
    ))]
    {
        unix::load_system_conf()
    }

    #[cfg(target_os = "macos")]
    {
        macos::load_system_conf()
    }

    #[cfg(target_os = "windows")]
    {
        windows::load_system_conf()
    }

    #[cfg(not(any(
        all(
            unix,
            not(target_os = "macos"),
            not(target_os = "ios"),
            not(target_os = "android")
        ),
        target_os = "macos",
        target_os = "windows"
    )))]
    {
        Err(unsupported_os_error())
    }
}

/// Reloads OS DNS configuration only when `prev_stamp` indicates a change (or
/// unconditionally on platforms that read dynamic OS APIs).
#[cfg(all(not(target_arch = "wasm32"), any(feature = "dns", test)))]
pub(crate) fn reload_system_conf_if_changed(
    prev_stamp: Option<&ReloadStamp>,
) -> Result<ReloadOutcome, AioductError> {
    #[cfg(all(
        unix,
        not(target_os = "macos"),
        not(target_os = "ios"),
        not(target_os = "android")
    ))]
    {
        unix::reload_system_conf_if_changed(prev_stamp)
    }

    #[cfg(target_os = "macos")]
    {
        macos::reload_system_conf_if_changed(prev_stamp)
    }

    #[cfg(target_os = "windows")]
    {
        windows::reload_system_conf_if_changed(prev_stamp)
    }

    #[cfg(not(any(
        all(
            unix,
            not(target_os = "macos"),
            not(target_os = "ios"),
            not(target_os = "android")
        ),
        target_os = "macos",
        target_os = "windows"
    )))]
    {
        let _ = prev_stamp;
        Err(unsupported_os_error())
    }
}

#[cfg(all(
    not(target_arch = "wasm32"),
    any(feature = "dns", test),
    not(any(
        all(
            unix,
            not(target_os = "macos"),
            not(target_os = "ios"),
            not(target_os = "android")
        ),
        target_os = "macos",
        target_os = "windows"
    ))
))]
fn unsupported_os_error() -> AioductError {
    #[cfg(target_os = "android")]
    {
        AioductError::Unsupported(
            "system DNS configuration reading is unsupported on Android; use SystemResolver instead"
                .to_owned(),
        )
    }

    #[cfg(not(target_os = "android"))]
    {
        AioductError::Unsupported(format!(
            "system DNS configuration reading is unsupported on `{}`; use SystemResolver instead",
            std::env::consts::OS
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::config::{LookupSource, NameServer};

    #[test]
    fn assemble_unix_snapshot_merges_resolv_hosts_and_nsswitch() {
        let resolv = "\
nameserver 127.0.0.53
search prod.svc.cluster.local cluster.local
options ndots:5
";
        let hosts = HostsTable::parse("127.0.0.1 localhost\n");
        let nss = "hosts: files resolve [!UNAVAIL=return] dns\n";

        let snap = assemble_unix_snapshot(resolv, hosts, Some(nss));
        assert_eq!(
            snap.config.name_servers,
            vec![NameServer::udp("127.0.0.53:53".parse().unwrap())]
        );
        assert_eq!(
            snap.config.options.lookup_order,
            vec![LookupSource::Files, LookupSource::Dns]
        );
        assert!(snap.unhandled_policy.systemd_resolved_nss);
        assert!(snap.unhandled_policy.systemd_resolved_stub);
        assert!(!snap.unhandled_policy.has_unhandled_policy());

        // Flat resolv.conf bypassing systemd-resolved stub flags unhandled policy.
        let flat = assemble_unix_snapshot("nameserver 8.8.8.8\n", HostsTable::default(), Some(nss));
        assert!(flat.unhandled_policy.systemd_resolved_nss);
        assert!(!flat.unhandled_policy.systemd_resolved_stub);
        assert!(flat.unhandled_policy.has_unhandled_policy());
    }

    #[test]
    fn openbsd_lookup_precedes_missing_or_present_nsswitch() {
        let snap = assemble_unix_snapshot(
            "lookup bind file\nnameserver 1.1.1.1\n",
            HostsTable::default(),
            None,
        );
        assert_eq!(
            snap.config.options.lookup_order,
            vec![LookupSource::Dns, LookupSource::Files]
        );
        assert!(!snap.unhandled_policy.has_unhandled_policy());
    }

    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    #[test]
    fn load_system_conf_dispatcher_smoke() {
        let snapshot = load_system_conf().expect("native OS system DNS config should load");
        assert!(
            snapshot
                .config
                .name_servers
                .iter()
                .all(|ns| ns.addr.port() != 0)
        );
    }
}
