//! Unix (`/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf`, and
//! `/etc/gai.conf`) OS DNS configuration loader.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{self, Read};
use std::path::Path;

use super::{
    FileStamp, GaiConfReloadState, GaiFileStamp, ReloadOutcome, ReloadStamp,
    assemble_unix_snapshot, read_hosts_file_optional,
};
use crate::AioductError;
use crate::dns::addr_select::AddressSelectionPolicy;
use crate::dns::config::SystemConfigSnapshot;

#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "android")))]
const RESOLV_CONF_PATH: &str = "/etc/resolv.conf";
#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "android")))]
const HOSTS_PATH: &str = "/etc/hosts";
#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "android")))]
const NSSWITCH_PATH: &str = "/etc/nsswitch.conf";
#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "android")))]
const GAI_CONF_PATH: &str = "/etc/gai.conf";

#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "android")))]
pub(super) fn load_system_conf() -> Result<SystemConfigSnapshot, AioductError> {
    let (snapshot, _) = load_unix_from_paths(
        Path::new(RESOLV_CONF_PATH),
        Path::new(HOSTS_PATH),
        Path::new(NSSWITCH_PATH),
        Path::new(GAI_CONF_PATH),
        None,
    )?;
    Ok(snapshot)
}

#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "android")))]
pub(super) fn reload_system_conf_if_changed(
    prev_stamp: Option<&ReloadStamp>,
) -> Result<ReloadOutcome, AioductError> {
    reload_unix_from_paths_if_changed(
        Path::new(RESOLV_CONF_PATH),
        Path::new(HOSTS_PATH),
        Path::new(NSSWITCH_PATH),
        Path::new(GAI_CONF_PATH),
        prev_stamp,
    )
}

enum GaiConfReadOutcome {
    Frozen(AddressSelectionPolicy),
    WatchingLoaded {
        policy: AddressSelectionPolicy,
        stamp: GaiFileStamp,
    },
    Missing,
    /// `/etc/gai.conf` is a directory (for example a Docker/Kubernetes bind
    /// mount of a missing host file): skip reading to avoid BSD `read(dir)`
    /// hazards, reset to RFC 6724 defaults, and record the directory stamp so
    /// unchanged checks do not spin.
    Directory(GaiFileStamp),
    PermissionDenied,
    /// Deterministic path-resolution failure (`ELOOP` / `ENOTDIR`): preserve
    /// prior policy without blocking `/etc/resolv.conf` reloads and stabilize
    /// on `GaiFileStamp::StatOtherError` so unchanged checks do not spin.
    PathError,
    OtherIoError(io::Error),
}

pub(super) fn reload_unix_from_paths_if_changed(
    resolv_path: &Path,
    hosts_path: &Path,
    nsswitch_path: &Path,
    gai_conf_path: &Path,
    prev_stamp: Option<&ReloadStamp>,
) -> Result<ReloadOutcome, AioductError> {
    // Capture metadata once before reading so any concurrent edit or deletion
    // during reading still produces a different stamp on the next reload check.
    let base_files = vec![
        FileStamp::from_path(resolv_path),
        FileStamp::from_path(hosts_path),
        FileStamp::from_path(nsswitch_path),
    ];

    let mut base_changed = true;
    let mut frozen_policy: Option<AddressSelectionPolicy> = None;
    let mut prior_watching: Option<(GaiFileStamp, AddressSelectionPolicy, bool)> = None;
    let mut pre_read_gai_stamp = GaiFileStamp::Missing;

    match prev_stamp {
        Some(ReloadStamp::UnixFiles {
            base_files: prev_base,
            gai: GaiConfReloadState::Frozen(policy),
        }) => {
            if prev_base == &base_files {
                return Ok(ReloadOutcome::Unchanged);
            }
            frozen_policy = Some(policy.as_ref().clone());
        }
        Some(ReloadStamp::UnixFiles {
            base_files: prev_base,
            gai:
                GaiConfReloadState::Watching {
                    stamp: prev_gai_stamp,
                    policy: prev_policy,
                    reload_enabled: prev_reload_enabled,
                },
        }) => {
            let current_gai_stamp = GaiFileStamp::from_path(gai_conf_path);
            base_changed = prev_base != &base_files;
            if !base_changed && prev_gai_stamp == &current_gai_stamp {
                return Ok(ReloadOutcome::Unchanged);
            }
            pre_read_gai_stamp = current_gai_stamp;
            prior_watching = Some((
                *prev_gai_stamp,
                prev_policy.as_ref().clone(),
                *prev_reload_enabled,
            ));
        }
        None => {
            pre_read_gai_stamp = GaiFileStamp::from_path(gai_conf_path);
        }
        #[cfg(test)]
        Some(ReloadStamp::Files(_)) => {
            pre_read_gai_stamp = GaiFileStamp::from_path(gai_conf_path);
        }
        #[cfg(any(target_os = "macos", target_os = "windows", test))]
        Some(ReloadStamp::AlwaysRefresh) => {
            pre_read_gai_stamp = GaiFileStamp::from_path(gai_conf_path);
        }
    }

    let (mut snapshot, gai_outcome) = load_unix_from_paths(
        resolv_path,
        hosts_path,
        nsswitch_path,
        gai_conf_path,
        frozen_policy,
    )?;

    let retain_prior_policy = |prior: Option<(GaiFileStamp, AddressSelectionPolicy, bool)>| {
        prior.unwrap_or_else(|| {
            (
                GaiFileStamp::StatOtherError,
                AddressSelectionPolicy::default(),
                false,
            )
        })
    };

    let gai = match gai_outcome {
        GaiConfReadOutcome::Frozen(policy) => {
            snapshot.config.address_selection_policy = policy.clone();
            GaiConfReloadState::Frozen(Box::new(policy))
        }
        GaiConfReadOutcome::WatchingLoaded { policy, stamp } => {
            // Pair with the `fstat` stamp captured on the opened descriptor
            // before reading (never `GaiFileStamp::Missing`), eliminating
            // create/delete path-lookup TOCTOU races while still detecting
            // concurrent in-place edits or deletions on the next check.
            snapshot.config.address_selection_policy = policy.clone();
            GaiConfReloadState::Watching {
                stamp,
                policy: Box::new(policy),
                reload_enabled: true,
            }
        }
        GaiConfReadOutcome::Missing => {
            let default_policy = AddressSelectionPolicy::default();
            snapshot.config.address_selection_policy = default_policy.clone();
            GaiConfReloadState::Watching {
                stamp: GaiFileStamp::Missing,
                policy: Box::new(default_policy),
                reload_enabled: false,
            }
        }
        GaiConfReadOutcome::Directory(fd_stamp) => {
            let default_policy = AddressSelectionPolicy::default();
            snapshot.config.address_selection_policy = default_policy.clone();
            GaiConfReloadState::Watching {
                stamp: fd_stamp,
                policy: Box::new(default_policy),
                reload_enabled: false,
            }
        }
        GaiConfReadOutcome::PermissionDenied => {
            // Never block `/etc/resolv.conf` or `/etc/hosts` reloads when
            // `/etc/gai.conf` has restricted permissions. Preserve the last
            // confirmed policy (or RFC 6724 defaults on initial load) and
            // never store `GaiFileStamp::Missing` (so a subsequent deletion
            // always triggers a reset to RFC 6724 defaults).
            let (_, policy, reload_enabled) = retain_prior_policy(prior_watching);
            let error_stamp = match pre_read_gai_stamp {
                GaiFileStamp::Present(s) => GaiFileStamp::Present(s),
                GaiFileStamp::Missing
                | GaiFileStamp::StatPermissionDenied
                | GaiFileStamp::StatOtherError => GaiFileStamp::StatPermissionDenied,
            };
            snapshot.config.address_selection_policy = policy.clone();
            GaiConfReloadState::Watching {
                stamp: error_stamp,
                policy: Box::new(policy),
                reload_enabled,
            }
        }
        GaiConfReadOutcome::PathError => {
            let (_, policy, reload_enabled) = retain_prior_policy(prior_watching);
            snapshot.config.address_selection_policy = policy.clone();
            GaiConfReloadState::Watching {
                stamp: GaiFileStamp::StatOtherError,
                policy: Box::new(policy),
                reload_enabled,
            }
        }
        GaiConfReadOutcome::OtherIoError(err)
            if pre_read_gai_stamp == GaiFileStamp::StatOtherError =>
        {
            // `stat(2)` itself already failed with a deterministic path error
            // (for example `ELOOP` symlink loop, which is not yet a stable
            // `io::ErrorKind` variant): stabilize on `StatOtherError` so
            // unchanged checks do not spin while deletion/replacement recovers.
            let _ = err;
            let (_, policy, reload_enabled) = retain_prior_policy(prior_watching);
            snapshot.config.address_selection_policy = policy.clone();
            GaiConfReloadState::Watching {
                stamp: GaiFileStamp::StatOtherError,
                policy: Box::new(policy),
                reload_enabled,
            }
        }
        GaiConfReadOutcome::OtherIoError(err) => {
            // For genuinely transient I/O errors on an existing file (e.g.,
            // `EMFILE`/`EIO`): if base files did not change on reload,
            // propagate `Err` so `SystemConfig` retains the prior confirmed
            // state and retries next cycle; if base files changed (or initial
            // load), apply the base update while preserving prior policy/stamp.
            if !base_changed && prior_watching.is_some() {
                return Err(err.into());
            }
            let (prev_gai_stamp, policy, reload_enabled) = retain_prior_policy(prior_watching);
            snapshot.config.address_selection_policy = policy.clone();
            GaiConfReloadState::Watching {
                stamp: prev_gai_stamp,
                policy: Box::new(policy),
                reload_enabled,
            }
        }
    };

    Ok(ReloadOutcome::Updated {
        snapshot: Box::new(snapshot),
        stamp: ReloadStamp::UnixFiles { base_files, gai },
    })
}

fn load_unix_from_paths(
    resolv_path: &Path,
    hosts_path: &Path,
    nsswitch_path: &Path,
    gai_conf_path: &Path,
    frozen_policy: Option<AddressSelectionPolicy>,
) -> Result<(SystemConfigSnapshot, GaiConfReadOutcome), AioductError> {
    let resolv_bytes = fs::read(resolv_path)?;
    let resolv_text = String::from_utf8_lossy(&resolv_bytes);

    let hosts = read_hosts_file_optional(hosts_path);

    // BSDs (OpenBSD/FreeBSD) and minimal containers commonly omit nsswitch.conf.
    let nss_text = fs::read(nsswitch_path)
        .ok()
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned());

    let mut snapshot = assemble_unix_snapshot(&resolv_text, hosts, nss_text.as_deref(), None);

    if let Some(policy) = frozen_policy {
        snapshot.config.address_selection_policy = policy.clone();
        return Ok((snapshot, GaiConfReadOutcome::Frozen(policy)));
    }

    let outcome = match fs::File::open(gai_conf_path) {
        Ok(mut file) => {
            // Capture `fstat` metadata on the open file descriptor BEFORE
            // reading so there is zero path-lookup TOCTOU and in-place edits
            // during `read_to_end` are still detected on the next check.
            // Also guard `meta.is_dir()` before reading to avoid BSD raw
            // directory reads and Docker/K8s empty-directory bind-mount spins.
            let fd_stamp = match file.metadata() {
                Ok(meta) => {
                    let stamp = GaiFileStamp::Present(FileStamp::from_metadata(&meta));
                    if meta.is_dir() {
                        return Ok((snapshot, GaiConfReadOutcome::Directory(stamp)));
                    }
                    stamp
                }
                Err(_) => GaiFileStamp::StatOtherError,
            };
            let mut bytes = Vec::new();
            match file.read_to_end(&mut bytes) {
                Ok(_) => {
                    let gai_text = String::from_utf8_lossy(&bytes);
                    let parsed = AddressSelectionPolicy::parse_gai_conf_detailed(&gai_text);
                    snapshot.config.address_selection_policy = parsed.policy.clone();
                    if parsed.reload {
                        GaiConfReadOutcome::WatchingLoaded {
                            policy: parsed.policy,
                            stamp: fd_stamp,
                        }
                    } else {
                        GaiConfReadOutcome::Frozen(parsed.policy)
                    }
                }
                Err(err) => GaiConfReadOutcome::OtherIoError(err),
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => GaiConfReadOutcome::Missing,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            GaiConfReadOutcome::PermissionDenied
        }
        Err(err) if err.kind() == io::ErrorKind::NotADirectory => GaiConfReadOutcome::PathError,
        Err(err) => GaiConfReadOutcome::OtherIoError(err),
    };
    Ok((snapshot, outcome))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::net::IpAddr;
    use std::os::unix::fs::{PermissionsExt, symlink};

    use tempfile::TempDir;

    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn expect_updated(out: ReloadOutcome) -> (Box<SystemConfigSnapshot>, ReloadStamp) {
        let ReloadOutcome::Updated { snapshot, stamp } = out else {
            panic!("expected ReloadOutcome::Updated, got Unchanged");
        };
        (snapshot, stamp)
    }

    fn set_mode(path: &Path, mode: u32) {
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_mode(mode);
        fs::set_permissions(path, perms).unwrap();
    }

    #[test]
    fn gai_conf_reload_yes_updates_policy_deletion_resets_and_eacces_never_blocks_resolv() {
        let dir = TempDir::new().unwrap();
        let resolv = dir.path().join("resolv.conf");
        let hosts = dir.path().join("hosts");
        let nss = dir.path().join("nsswitch.conf");
        let gai = dir.path().join("gai.conf");

        fs::write(&resolv, "nameserver 192.0.2.53\n").unwrap();
        fs::write(&hosts, "127.0.0.1 localhost\n").unwrap();
        fs::write(&gai, "reload yes\nprecedence ::ffff:0:0/96 100\n").unwrap();

        // 1. Initial load picks up custom policy with Watching(reload_enabled=true).
        let (snap1, stamp1) = expect_updated(
            reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, None).unwrap(),
        );
        assert_eq!(
            snap1
                .config
                .address_selection_policy()
                .precedence(ip("198.51.100.1")),
            100
        );
        assert!(stamp1.needs_fast_policy_reload());

        // Non-UnixFiles stamp variants (test-only `Files` / `AlwaysRefresh`) fall back cleanly.
        let (snap_files, _) = expect_updated(
            reload_unix_from_paths_if_changed(
                &resolv,
                &hosts,
                &nss,
                &gai,
                Some(&ReloadStamp::Files(Vec::new())),
            )
            .unwrap(),
        );
        assert_eq!(
            snap_files
                .config
                .address_selection_policy()
                .precedence(ip("198.51.100.1")),
            100
        );
        let (snap_refresh, _) = expect_updated(
            reload_unix_from_paths_if_changed(
                &resolv,
                &hosts,
                &nss,
                &gai,
                Some(&ReloadStamp::AlwaysRefresh),
            )
            .unwrap(),
        );
        assert_eq!(
            snap_refresh
                .config
                .address_selection_policy()
                .precedence(ip("198.51.100.1")),
            100
        );

        // 2. Unchanged files return Unchanged.
        assert_eq!(
            reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, Some(&stamp1)).unwrap(),
            ReloadOutcome::Unchanged
        );

        // 3. Atomic rewrite of gai.conf (different inode/size) updates policy without
        //    changing upstream topology fingerprint.
        let gai_tmp = dir.path().join("gai.conf.new");
        fs::write(
            &gai_tmp,
            "reload yes\nprecedence ::ffff:0:0/96 12\nprecedence ::/0 40\n",
        )
        .unwrap();
        fs::rename(&gai_tmp, &gai).unwrap();
        let (snap3, stamp3) = expect_updated(
            reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, Some(&stamp1)).unwrap(),
        );
        assert!(snap1.topology_matches(&snap3));
        assert_eq!(
            snap3
                .config
                .address_selection_policy()
                .precedence(ip("198.51.100.1")),
            12
        );

        // 4. Transient PermissionDenied (when not running as root) preserves the prior
        //    confirmed policy WITHOUT blocking a simultaneous resolv.conf reload, and
        //    avoids spinning while permissions remain unchanged.
        set_mode(&gai, 0o000);
        let resolv_tmp = dir.path().join("resolv.conf.new");
        fs::write(&resolv_tmp, "nameserver 192.0.2.99\n").unwrap();
        fs::rename(&resolv_tmp, &resolv).unwrap();
        let mut active_stamp = stamp3;
        if fs::read(&gai).is_err() {
            let (snap_e, stamp_e) = expect_updated(
                reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, Some(&active_stamp))
                    .unwrap(),
            );
            assert_eq!(
                snap_e.config.name_servers()[0].addr(),
                "192.0.2.99:53".parse().unwrap(),
                "unreadable gai.conf must not block resolv.conf reload"
            );
            assert_eq!(
                snap_e
                    .config
                    .address_selection_policy()
                    .precedence(ip("198.51.100.1")),
                12,
                "unreadable gai.conf must retain prior confirmed policy"
            );
            assert_eq!(
                reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, Some(&stamp_e))
                    .unwrap(),
                ReloadOutcome::Unchanged
            );
            active_stamp = stamp_e;
        }

        // 5. Restoring permissions (`chmod 0644`) is detected immediately via FileStamp
        //    mode/ctime change, and deleting gai.conf cleanly resets to RFC 6724 defaults.
        set_mode(&gai, 0o644);
        if let ReloadOutcome::Updated { snapshot, stamp } =
            reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, Some(&active_stamp))
                .unwrap()
        {
            assert_eq!(
                snapshot
                    .config
                    .address_selection_policy()
                    .precedence(ip("198.51.100.1")),
                12
            );
            active_stamp = stamp;
        }

        fs::remove_file(&gai).unwrap();
        let (snap4, stamp4) = expect_updated(
            reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, Some(&active_stamp))
                .unwrap(),
        );
        assert_eq!(
            snap4.config.address_selection_policy(),
            &AddressSelectionPolicy::default()
        );
        assert!(!stamp4.needs_fast_policy_reload());
        assert!(matches!(
            stamp4,
            ReloadStamp::UnixFiles {
                gai: GaiConfReloadState::Watching {
                    stamp: GaiFileStamp::Missing,
                    reload_enabled: false,
                    ..
                },
                ..
            }
        ));
    }

    #[test]
    fn gai_conf_symlink_stat_eacces_then_delete_resets_to_default_without_stranding() {
        let dir = TempDir::new().unwrap();
        let resolv = dir.path().join("resolv.conf");
        let hosts = dir.path().join("hosts");
        let nss = dir.path().join("nsswitch.conf");
        let sub = dir.path().join("gai.d");
        fs::create_dir(&sub).unwrap();
        let target = sub.join("custom.conf");
        let gai = dir.path().join("gai.conf");

        fs::write(&resolv, "nameserver 192.0.2.53\n").unwrap();
        fs::write(&target, "reload yes\nprecedence ::ffff:0:0/96 100\n").unwrap();
        symlink(&target, &gai).unwrap();

        let (snap1, stamp1) = expect_updated(
            reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, None).unwrap(),
        );
        assert_eq!(
            snap1
                .config
                .address_selection_policy()
                .precedence(ip("198.51.100.1")),
            100
        );
        assert!(stamp1.needs_fast_policy_reload());

        // Revoke search permission on target directory so `stat` itself returns EACCES.
        set_mode(&sub, 0o000);
        if fs::metadata(&gai).is_err() {
            let (snap2, stamp2) = expect_updated(
                reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, Some(&stamp1))
                    .unwrap(),
            );
            assert_eq!(
                snap2
                    .config
                    .address_selection_policy()
                    .precedence(ip("198.51.100.1")),
                100,
                "directory EACCES must preserve prior confirmed policy"
            );
            assert!(matches!(
                stamp2,
                ReloadStamp::UnixFiles {
                    gai: GaiConfReloadState::Watching {
                        stamp: GaiFileStamp::StatPermissionDenied,
                        reload_enabled: true,
                        ..
                    },
                    ..
                }
            ));
            assert_eq!(
                reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, Some(&stamp2))
                    .unwrap(),
                ReloadOutcome::Unchanged
            );

            // Removing the symlink transitions `StatPermissionDenied` -> `Missing`,
            // resetting cleanly to RFC 6724 defaults and stopping 1s fast polling.
            fs::remove_file(&gai).unwrap();
            let (snap3, stamp3) = expect_updated(
                reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, Some(&stamp2))
                    .unwrap(),
            );
            assert_eq!(
                snap3.config.address_selection_policy(),
                &AddressSelectionPolicy::default()
            );
            assert!(!stamp3.needs_fast_policy_reload());
            assert!(matches!(
                stamp3,
                ReloadStamp::UnixFiles {
                    gai: GaiConfReloadState::Watching {
                        stamp: GaiFileStamp::Missing,
                        reload_enabled: false,
                        ..
                    },
                    ..
                }
            ));
        }

        set_mode(&sub, 0o755);
    }

    #[test]
    fn gai_conf_directory_symlink_loop_and_notdir_stabilize_without_spinning_and_recover() {
        let dir = TempDir::new().unwrap();
        let resolv = dir.path().join("resolv.conf");
        let hosts = dir.path().join("hosts");
        let nss = dir.path().join("nsswitch.conf");
        let gai = dir.path().join("gai.conf");
        fs::write(&resolv, "nameserver 192.0.2.53\n").unwrap();

        // 1. Initial empty directory (Docker/K8s bind-mount hazard): falls back
        //    to defaults, does not spin, and recovers when replaced by a file.
        fs::create_dir(&gai).unwrap();
        let (snap_dir0, stamp_dir0) = expect_updated(
            reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, None).unwrap(),
        );
        assert_eq!(
            snap_dir0.config.address_selection_policy(),
            &AddressSelectionPolicy::default()
        );
        assert!(!stamp_dir0.needs_fast_policy_reload());
        assert_eq!(
            reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, Some(&stamp_dir0))
                .unwrap(),
            ReloadOutcome::Unchanged,
            "unchanged directory at gai.conf must not spin"
        );

        // Replace directory with active `reload yes` file -> picks up custom policy.
        fs::remove_dir(&gai).unwrap();
        fs::write(&gai, "reload yes\nprecedence ::ffff:0:0/96 100\n").unwrap();
        let (snap_file, stamp_file) = expect_updated(
            reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, Some(&stamp_dir0))
                .unwrap(),
        );
        assert_eq!(
            snap_file
                .config
                .address_selection_policy()
                .precedence(ip("198.51.100.1")),
            100
        );
        assert!(stamp_file.needs_fast_policy_reload());

        // 2. Replacing an active `reload yes` file with a directory resets to defaults,
        //    stops 1s fast polling, and stabilizes without spinning.
        fs::remove_file(&gai).unwrap();
        fs::create_dir(&gai).unwrap();
        let (snap_dir1, stamp_dir1) = expect_updated(
            reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, Some(&stamp_file))
                .unwrap(),
        );
        assert_eq!(
            snap_dir1.config.address_selection_policy(),
            &AddressSelectionPolicy::default()
        );
        assert!(!stamp_dir1.needs_fast_policy_reload());
        assert_eq!(
            reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, Some(&stamp_dir1))
                .unwrap(),
            ReloadOutcome::Unchanged
        );

        // 3. Symlink loop (`ELOOP`) replacing an active `reload yes` file preserves
        //    prior policy, stabilizes without spinning, and resets cleanly on deletion.
        fs::remove_dir(&gai).unwrap();
        fs::write(&gai, "reload yes\nprecedence ::ffff:0:0/96 88\n").unwrap();
        let (_, stamp_active) = expect_updated(
            reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, Some(&stamp_dir1))
                .unwrap(),
        );

        let loop_a = dir.path().join("loop.a");
        let loop_b = dir.path().join("loop.b");
        symlink(&loop_b, &loop_a).unwrap();
        symlink(&loop_a, &loop_b).unwrap();
        fs::remove_file(&gai).unwrap();
        symlink(&loop_a, &gai).unwrap();

        let (snap_loop, stamp_loop) = expect_updated(
            reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, Some(&stamp_active))
                .unwrap(),
        );
        assert_eq!(
            snap_loop
                .config
                .address_selection_policy()
                .precedence(ip("198.51.100.1")),
            88
        );
        assert_eq!(
            reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, Some(&stamp_loop))
                .unwrap(),
            ReloadOutcome::Unchanged,
            "persistent ELOOP must not spin"
        );

        fs::remove_file(&gai).unwrap();
        let (snap_del, stamp_del) = expect_updated(
            reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, Some(&stamp_loop))
                .unwrap(),
        );
        assert_eq!(
            snap_del.config.address_selection_policy(),
            &AddressSelectionPolicy::default()
        );
        assert!(!stamp_del.needs_fast_policy_reload());

        // 4. `ENOTDIR` path error (parent component is a regular file) falls back to
        //    defaults cleanly and stabilizes on `StatOtherError` without spinning.
        let regular_parent = dir.path().join("not_a_dir");
        fs::write(&regular_parent, "x").unwrap();
        let notdir_gai = regular_parent.join("gai.conf");
        let (snap_nd, stamp_nd) = expect_updated(
            reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &notdir_gai, None).unwrap(),
        );
        assert_eq!(
            snap_nd.config.address_selection_policy(),
            &AddressSelectionPolicy::default()
        );
        assert_eq!(
            reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &notdir_gai, Some(&stamp_nd))
                .unwrap(),
            ReloadOutcome::Unchanged
        );
    }

    #[test]
    fn gai_conf_initial_eacces_allows_resolv_reloads_and_recovers_on_chmod() {
        let dir = TempDir::new().unwrap();
        let resolv = dir.path().join("resolv.conf");
        let hosts = dir.path().join("hosts");
        let nss = dir.path().join("nsswitch.conf");
        let gai = dir.path().join("gai.conf");

        fs::write(&resolv, "nameserver 192.0.2.1\n").unwrap();
        fs::write(&gai, "reload yes\nprecedence ::ffff:0:0/96 200\n").unwrap();
        set_mode(&gai, 0o000);
        if fs::read(&gai).is_err() {
            // Initial load falls back to defaults without failing startup.
            let (snap1, stamp1) = expect_updated(
                reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, None).unwrap(),
            );
            assert_eq!(
                snap1.config.address_selection_policy(),
                &AddressSelectionPolicy::default()
            );
            assert!(!stamp1.needs_fast_policy_reload());

            // Unchanged unreadable file does not spin.
            assert_eq!(
                reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, Some(&stamp1))
                    .unwrap(),
                ReloadOutcome::Unchanged
            );

            // Changing resolv.conf while gai.conf is still 0000 succeeds cleanly.
            let resolv_tmp = dir.path().join("resolv.conf.tmp");
            fs::write(&resolv_tmp, "nameserver 192.0.2.2\n").unwrap();
            fs::rename(&resolv_tmp, &resolv).unwrap();
            let (snap2, stamp2) = expect_updated(
                reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, Some(&stamp1))
                    .unwrap(),
            );
            assert_eq!(
                snap2.config.name_servers()[0].addr(),
                "192.0.2.2:53".parse().unwrap()
            );
            assert_eq!(
                snap2.config.address_selection_policy(),
                &AddressSelectionPolicy::default()
            );

            // `chmod 0644` is detected via mode/ctime in FileStamp and loads the policy!
            set_mode(&gai, 0o644);
            let (snap3, stamp3) = expect_updated(
                reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, Some(&stamp2))
                    .unwrap(),
            );
            assert_eq!(
                snap3
                    .config
                    .address_selection_policy()
                    .precedence(ip("198.51.100.1")),
                200
            );
            assert!(stamp3.needs_fast_policy_reload());
        } else {
            set_mode(&gai, 0o644);
        }
    }

    #[test]
    fn gai_conf_state_transitions_missing_created_frozen_deleted_and_symlink() {
        let dir = TempDir::new().unwrap();
        let resolv = dir.path().join("resolv.conf");
        let hosts = dir.path().join("hosts");
        let nss = dir.path().join("nsswitch.conf");
        let gai = dir.path().join("gai.conf");
        fs::write(&resolv, "nameserver 192.0.2.53\n").unwrap();

        // 1. Initial missing -> later created with `reload yes` via symlink ->
        //    atomic symlink target swap -> switched to `reload no` (Frozen) -> deleted.
        let (snap0, stamp0) = expect_updated(
            reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, None).unwrap(),
        );
        assert_eq!(
            snap0.config.address_selection_policy(),
            &AddressSelectionPolicy::default()
        );
        assert!(!stamp0.needs_fast_policy_reload());

        let target_a = dir.path().join("gai.a");
        let target_b = dir.path().join("gai.b");
        fs::write(&target_a, "reload yes\nprecedence ::ffff:0:0/96 150\n").unwrap();
        fs::write(&target_b, "reload yes\nprecedence ::ffff:0:0/96 180\n").unwrap();
        symlink(&target_a, &gai).unwrap();

        let (snap1, stamp1) = expect_updated(
            reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, Some(&stamp0)).unwrap(),
        );
        assert_eq!(
            snap1
                .config
                .address_selection_policy()
                .precedence(ip("198.51.100.1")),
            150
        );
        assert!(stamp1.needs_fast_policy_reload());

        // Atomic symlink swap changes target inode (`fs::metadata` follows symlinks).
        let link_tmp = dir.path().join("gai.link.tmp");
        symlink(&target_b, &link_tmp).unwrap();
        fs::rename(&link_tmp, &gai).unwrap();
        let (snap2, stamp2) = expect_updated(
            reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, Some(&stamp1)).unwrap(),
        );
        assert_eq!(
            snap2
                .config
                .address_selection_policy()
                .precedence(ip("198.51.100.1")),
            180
        );

        // Transition from `reload yes` (Watching) -> `reload no` (Frozen).
        let target_c = dir.path().join("gai.c");
        fs::write(&target_c, "reload no\nprecedence ::ffff:0:0/96 77\n").unwrap();
        let link_tmp2 = dir.path().join("gai.link.tmp2");
        symlink(&target_c, &link_tmp2).unwrap();
        fs::rename(&link_tmp2, &gai).unwrap();
        let (snap3, stamp3) = expect_updated(
            reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, Some(&stamp2)).unwrap(),
        );
        assert_eq!(
            snap3
                .config
                .address_selection_policy()
                .precedence(ip("198.51.100.1")),
            77
        );
        assert!(!stamp3.needs_fast_policy_reload());
        assert!(matches!(
            stamp3,
            ReloadStamp::UnixFiles {
                gai: GaiConfReloadState::Frozen(_),
                ..
            }
        ));

        // Deleting a frozen gai.conf keeps the frozen policy even across resolv.conf reloads.
        fs::remove_file(&gai).unwrap();
        assert_eq!(
            reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, Some(&stamp3)).unwrap(),
            ReloadOutcome::Unchanged
        );
        let resolv_tmp = dir.path().join("resolv.conf.tmp");
        fs::write(&resolv_tmp, "nameserver 192.0.2.54\n").unwrap();
        fs::rename(&resolv_tmp, &resolv).unwrap();
        let (snap4, stamp4) = expect_updated(
            reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, Some(&stamp3)).unwrap(),
        );
        assert_eq!(
            snap4
                .config
                .address_selection_policy()
                .precedence(ip("198.51.100.1")),
            77,
            "frozen policy must survive gai.conf deletion and resolv.conf reload"
        );
        assert!(matches!(
            stamp4,
            ReloadStamp::UnixFiles {
                gai: GaiConfReloadState::Frozen(_),
                ..
            }
        ));

        // 2. Initial missing -> later created with omitted `reload` (`reload no` default) -> Frozen.
        let (_, stamp_missing) = expect_updated(
            reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, None).unwrap(),
        );
        fs::write(&gai, "precedence ::ffff:0:0/96 99\n").unwrap();
        let (snap6, stamp6) = expect_updated(
            reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, Some(&stamp_missing))
                .unwrap(),
        );
        assert_eq!(
            snap6
                .config
                .address_selection_policy()
                .precedence(ip("198.51.100.1")),
            99
        );
        assert!(matches!(
            stamp6,
            ReloadStamp::UnixFiles {
                gai: GaiConfReloadState::Frozen(_),
                ..
            }
        ));
    }

    #[test]
    fn gai_conf_default_and_reload_no_freeze_policy_across_resolv_reloads() {
        let dir = TempDir::new().unwrap();
        let resolv = dir.path().join("resolv.conf");
        let hosts = dir.path().join("hosts");
        let nss = dir.path().join("nsswitch.conf");
        let gai = dir.path().join("gai.conf");

        fs::write(&resolv, "nameserver 192.0.2.53\n").unwrap();
        // Default (omitted `reload`) means `reload no` per gai.conf(5).
        fs::write(&gai, "precedence ::ffff:0:0/96 100\n").unwrap();

        let (snap1, stamp1) = expect_updated(
            reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, None).unwrap(),
        );
        assert_eq!(
            snap1
                .config
                .address_selection_policy()
                .precedence(ip("198.51.100.1")),
            100
        );
        assert!(!stamp1.needs_fast_policy_reload());
        assert!(matches!(
            stamp1,
            ReloadStamp::UnixFiles {
                gai: GaiConfReloadState::Frozen(_),
                ..
            }
        ));

        // Modifying gai.conf alone produces Unchanged when frozen.
        let gai_tmp = dir.path().join("gai.conf.new");
        fs::write(&gai_tmp, "reload yes\nprecedence ::ffff:0:0/96 5\n").unwrap();
        fs::rename(&gai_tmp, &gai).unwrap();
        assert_eq!(
            reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, Some(&stamp1)).unwrap(),
            ReloadOutcome::Unchanged
        );

        // Even when resolv.conf changes, the frozen gai.conf policy is preserved verbatim.
        let resolv_tmp = dir.path().join("resolv.conf.new");
        fs::write(&resolv_tmp, "nameserver 192.0.2.54\n").unwrap();
        fs::rename(&resolv_tmp, &resolv).unwrap();
        let (snap3, stamp3) = expect_updated(
            reload_unix_from_paths_if_changed(&resolv, &hosts, &nss, &gai, Some(&stamp1)).unwrap(),
        );
        assert_eq!(
            snap3.config.name_servers()[0].addr(),
            "192.0.2.54:53".parse().unwrap()
        );
        assert_eq!(
            snap3
                .config
                .address_selection_policy()
                .precedence(ip("198.51.100.1")),
            100,
            "frozen gai.conf policy must survive resolv.conf reload"
        );
        assert!(matches!(
            stamp3,
            ReloadStamp::UnixFiles {
                gai: GaiConfReloadState::Frozen(_),
                ..
            }
        ));
    }
}
