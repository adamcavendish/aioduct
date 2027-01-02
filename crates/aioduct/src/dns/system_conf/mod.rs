//! Cross-platform OS DNS configuration parsers, native loaders, and lazy
//! async-safe reloading.

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_shim;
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
pub(crate) mod mdns_if;
#[cfg(all(not(target_arch = "wasm32"), any(feature = "dns", test)))]
pub(crate) mod reloader;

#[cfg(any(
    all(
        unix,
        not(target_os = "macos"),
        not(target_os = "ios"),
        not(target_os = "android"),
        feature = "dns"
    ),
    all(unix, test)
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
use self::resolv_conf::parse_resolv_conf;
#[cfg(all(not(target_arch = "wasm32"), any(feature = "dns", test)))]
use crate::AioductError;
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
use crate::dns::addr_select::AddressSelectionPolicy;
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
use crate::dns::config::DnsConfig;
#[cfg(any(
    all(not(target_arch = "wasm32"), feature = "dns"),
    test,
    feature = "__fuzz"
))]
use crate::dns::config::SystemConfigSnapshot;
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
    /// Unix permission/file-type mode bits (detects `chmod` readability changes).
    #[cfg(unix)]
    pub(crate) mode: u32,
    /// Unix owner UID (detects `chown` readability changes).
    #[cfg(unix)]
    pub(crate) uid: u32,
    /// Unix owner GID (detects `chgrp` readability changes).
    #[cfg(unix)]
    pub(crate) gid: u32,
    /// Unix metadata change timestamp seconds (detects permission/ACL changes).
    #[cfg(unix)]
    pub(crate) ctime: i64,
    /// Unix metadata change timestamp nanoseconds.
    #[cfg(unix)]
    pub(crate) ctime_nsec: i64,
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
    /// Captures metadata from an already-fetched [`fs::Metadata`] (such as
    /// `File::metadata` / `fstat` on an open descriptor).
    pub(crate) fn from_metadata(meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        let (dev, ino, mode, uid, gid, ctime, ctime_nsec) = {
            use std::os::unix::fs::MetadataExt;
            (
                meta.dev(),
                meta.ino(),
                meta.mode(),
                meta.uid(),
                meta.gid(),
                meta.ctime(),
                meta.ctime_nsec(),
            )
        };
        Self {
            modified: meta.modified().ok(),
            len: meta.len(),
            #[cfg(unix)]
            dev,
            #[cfg(unix)]
            ino,
            #[cfg(unix)]
            mode,
            #[cfg(unix)]
            uid,
            #[cfg(unix)]
            gid,
            #[cfg(unix)]
            ctime,
            #[cfg(unix)]
            ctime_nsec,
        }
    }

    /// Captures metadata for `path`, returning `None` if `path` cannot be
    /// stated.
    pub(crate) fn from_path(path: &Path) -> Option<Self> {
        let meta = fs::metadata(path).ok()?;
        Some(Self::from_metadata(&meta))
    }
}

/// Metadata observation for `/etc/gai.conf` that explicitly distinguishes a
/// missing file (`NotFound`) from `stat(2)` permission or I/O errors so a
/// deleted `reload yes` policy can never alias an error stamp and get stranded.
#[cfg(all(
    unix,
    any(
        all(
            not(target_os = "macos"),
            not(target_os = "ios"),
            not(target_os = "android"),
            feature = "dns"
        ),
        test
    )
))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GaiFileStamp {
    /// `/etc/gai.conf` does not exist (`NotFound`).
    Missing,
    /// `/etc/gai.conf` was stated successfully.
    Present(FileStamp),
    /// `stat(2)` failed with `PermissionDenied` (for example an unreadable
    /// parent directory of a symlink target).
    StatPermissionDenied,
    /// `stat(2)` failed with another I/O error (for example `ELOOP`).
    StatOtherError,
}

#[cfg(all(
    unix,
    any(
        all(
            not(target_os = "macos"),
            not(target_os = "ios"),
            not(target_os = "android"),
            feature = "dns"
        ),
        test
    )
))]
impl GaiFileStamp {
    pub(crate) fn from_path(path: &Path) -> Self {
        match fs::metadata(path) {
            Ok(meta) => Self::Present(FileStamp::from_metadata(&meta)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Self::Missing,
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                Self::StatPermissionDenied
            }
            Err(_) => Self::StatOtherError,
        }
    }
}

/// Reload tracking state for Unix `/etc/gai.conf` respecting `gai.conf(5)`
/// `reload yes` / `reload no` semantics.
#[cfg(all(
    unix,
    any(
        all(
            not(target_os = "macos"),
            not(target_os = "ios"),
            not(target_os = "android"),
            feature = "dns"
        ),
        test
    )
))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum GaiConfReloadState {
    /// Watching `/etc/gai.conf` for edits, creation, removal, or readability
    /// changes (`reload yes`, or file was absent / unreadable on initial load).
    ///
    /// Carries the last confirmed `policy` so transient `PermissionDenied`
    /// errors on `/etc/gai.conf` never block `/etc/resolv.conf` reloads and
    /// never silently reset a confirmed policy to defaults.
    Watching {
        stamp: GaiFileStamp,
        policy: Box<AddressSelectionPolicy>,
        reload_enabled: bool,
    },
    /// Frozen policy (`reload no`, or omitted `reload` default per `gai.conf(5)`):
    /// retained across subsequent reloads without re-reading `/etc/gai.conf`.
    Frozen(Box<AddressSelectionPolicy>),
}

/// Change-detection token produced by a system configuration loader.
#[cfg(all(not(target_arch = "wasm32"), any(feature = "dns", test)))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ReloadStamp {
    /// Unit-test helper stamp for generic file-stamp reloader tests.
    #[cfg(test)]
    Files(Vec<Option<FileStamp>>),
    /// Unix file metadata snapshots paired with `/etc/gai.conf` reload state.
    #[cfg(all(
        unix,
        any(
            all(
                not(target_os = "macos"),
                not(target_os = "ios"),
                not(target_os = "android"),
                feature = "dns"
            ),
            test
        )
    ))]
    UnixFiles {
        base_files: Vec<Option<FileStamp>>,
        gai: GaiConfReloadState,
    },
    /// Platform queries dynamic OS APIs directly whenever the reload interval
    /// elapses (used on macOS and Windows).
    #[cfg(any(target_os = "macos", target_os = "windows", test))]
    AlwaysRefresh,
}

#[cfg(all(not(target_arch = "wasm32"), any(feature = "dns", test)))]
impl ReloadStamp {
    /// Returns `true` when an actively watched `/etc/gai.conf` has opted into
    /// `reload yes`, requiring the RFC 6724 §8 `<= 1s` staleness bound for
    /// prefix policy table changes.
    pub(crate) const fn needs_fast_policy_reload(&self) -> bool {
        #[cfg(all(
            unix,
            any(
                all(
                    not(target_os = "macos"),
                    not(target_os = "ios"),
                    not(target_os = "android"),
                    feature = "dns"
                ),
                test
            )
        ))]
        {
            matches!(
                self,
                Self::UnixFiles {
                    gai: GaiConfReloadState::Watching {
                        reload_enabled: true,
                        ..
                    },
                    ..
                }
            )
        }
        #[cfg(not(all(
            unix,
            any(
                all(
                    not(target_os = "macos"),
                    not(target_os = "ios"),
                    not(target_os = "android"),
                    feature = "dns"
                ),
                test
            )
        )))]
        {
            let _ = self;
            false
        }
    }
}

/// Result of checking whether system DNS configuration changed.
#[cfg(all(not(target_arch = "wasm32"), any(feature = "dns", test)))]
#[cfg_attr(
    all(
        not(test),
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
    ),
    allow(dead_code)
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ReloadOutcome {
    /// Watched configuration files were unchanged; caller retains current state.
    #[cfg(any(
        all(
            unix,
            not(target_os = "macos"),
            not(target_os = "ios"),
            not(target_os = "android")
        ),
        test
    ))]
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
/// `hosts`, optional `nsswitch.conf`, and optional `gai.conf` contents.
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
    gai_conf_input: Option<&str>,
) -> SystemConfigSnapshot {
    let parsed_resolv = parse_resolv_conf(resolv_input);
    let mut options = parsed_resolv.options;

    if let Some(nss_text) = nsswitch_input
        && let Some(parsed_nss) = parse_nsswitch_hosts(nss_text)
        && parsed_resolv.explicit_lookup_order.is_none()
        && !parsed_nss.lookup_order.is_empty()
    {
        options.lookup_order = parsed_nss.lookup_order;
    }

    let address_selection_policy = gai_conf_input
        .map(AddressSelectionPolicy::parse_gai_conf)
        .unwrap_or_default();

    let config = DnsConfig {
        name_servers: parsed_resolv.name_servers,
        search: parsed_resolv.search,
        domain_routes: Vec::new(),
        options,
        address_selection_policy,
        ..DnsConfig::default()
    };

    SystemConfigSnapshot { config, hosts }
}

/// Reads an optional system `hosts` file, returning an empty [`HostsTable`]
/// when the file is absent or unreadable.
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
pub(crate) fn read_hosts_file_optional(path: &Path) -> HostsTable {
    match fs::read(path) {
        Ok(bytes) => HostsTable::parse_lossy(&bytes),
        Err(_) => HostsTable::default(),
    }
}

/// Loads a one-shot snapshot of the current operating system's DNS
/// configuration and hosts table.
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

        let snap = assemble_unix_snapshot(
            resolv,
            hosts,
            Some(nss),
            Some("precedence ::ffff:0:0/96 100\n"),
        );
        assert_eq!(
            snap.config.name_servers,
            vec![NameServer::udp("127.0.0.53:53".parse().unwrap()).unwrap()]
        );
        assert_eq!(
            snap.config.options.lookup_order,
            vec![LookupSource::Files, LookupSource::Dns]
        );
        assert_eq!(
            snap.config
                .address_selection_policy()
                .precedence("198.51.100.1".parse().unwrap()),
            100
        );
        assert!(snap.hosts.lookup("localhost", 80).is_some());

        let dns_first = assemble_unix_snapshot(
            "nameserver 8.8.8.8\n",
            HostsTable::default(),
            Some("hosts: resolve [!UNAVAIL=return] files\n"),
            None,
        );
        assert_eq!(
            dns_first.config.options.lookup_order,
            vec![LookupSource::Dns, LookupSource::Files]
        );
    }

    #[test]
    fn openbsd_lookup_precedes_missing_or_present_nsswitch() {
        let snap = assemble_unix_snapshot(
            "lookup bind file\nnameserver 1.1.1.1\n",
            HostsTable::default(),
            Some("hosts: files dns\n"),
            None,
        );
        assert_eq!(
            snap.config.options.lookup_order,
            vec![LookupSource::Dns, LookupSource::Files]
        );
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

    #[test]
    fn hosts_table_handles_ipv4_mapped_ipv6_distinct_and_colliding() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

        let cases = [
            (
                Ipv4Addr::new(192, 0, 2, 1),
                Ipv4Addr::new(255, 255, 255, 255).to_ipv6_mapped(),
                vec![
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 443),
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255)), 443),
                ],
                None,
            ),
            (
                Ipv4Addr::new(192, 0, 2, 1),
                Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped(),
                vec![SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                    443,
                )],
                None,
            ),
            (
                Ipv4Addr::new(192, 0, 2, 1),
                Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
                vec![SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                    443,
                )],
                Some(vec![SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
                    443,
                )]),
            ),
        ];

        for (ipv4_a, ipv6_a, expected_v4, expected_v6) in cases {
            let raw =
                format!("{ipv4_a}\tSERVICE.EXAMPLE alias-svc\n{ipv6_a}%eth0 service.example.\n");
            let table = HostsTable::parse_lossy(raw.as_bytes());
            assert_eq!(
                table.lookup_ips("service.example"),
                Some(&[IpAddr::V4(ipv4_a), IpAddr::V6(ipv6_a)][..])
            );
            assert_eq!(
                table.lookup_with_family("service.example", 443, crate::AddressFamily::Ipv4Only),
                Some(expected_v4)
            );
            assert_eq!(
                table.lookup_with_family("service.example", 443, crate::AddressFamily::Ipv6Only),
                expected_v6
            );

            let resolv = format!("nameserver {ipv4_a}\nnameserver {ipv6_a}%eth0\n");
            let parsed_resolv = parse_resolv_conf(&resolv);
            let snap = assemble_unix_snapshot(&resolv, table, None, None);
            assert!(!parsed_resolv.name_servers.is_empty());
            assert!(snap.topology_matches(&snap));

            let macos =
                format!("domain corp.example\nnameserver {ipv4_a}\nnameserver {ipv6_a}%eth0\n");
            assert!(
                self::macos_resolver::parse_macos_resolver_file("corp.example", &macos).is_some()
            );

            let adapter = self::windows_parse::WindowsAdapterDns {
                is_up: true,
                ipv4_metric: 10,
                ipv6_metric: 10,
                if_index: 1,
                dns_servers: vec![IpAddr::V4(ipv4_a), IpAddr::V6(ipv6_a)],
                dns_suffix: Some("corp.example".to_owned()),
                extra_dns_suffixes: vec![],
            };
            assert!(!self::windows_parse::extract_windows_name_servers(&[adapter]).is_empty());
        }
    }
}
