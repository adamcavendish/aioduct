//! Unix (`/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf`) OS DNS
//! configuration loader.

#![forbid(unsafe_code)]

use std::fs;
use std::io;
use std::path::Path;

use super::{
    FileStamp, ReloadOutcome, ReloadStamp, assemble_unix_snapshot, read_hosts_file_optional,
};
use crate::AioductError;
use crate::dns::config::SystemConfigSnapshot;

const RESOLV_CONF_PATH: &str = "/etc/resolv.conf";
const HOSTS_PATH: &str = "/etc/hosts";
const NSSWITCH_PATH: &str = "/etc/nsswitch.conf";

pub(super) fn load_system_conf() -> Result<SystemConfigSnapshot, AioductError> {
    load_unix_from_paths(
        Path::new(RESOLV_CONF_PATH),
        Path::new(HOSTS_PATH),
        Path::new(NSSWITCH_PATH),
    )
}

pub(super) fn reload_system_conf_if_changed(
    prev_stamp: Option<&ReloadStamp>,
) -> Result<ReloadOutcome, AioductError> {
    let resolv = Path::new(RESOLV_CONF_PATH);
    let hosts = Path::new(HOSTS_PATH);
    let nsswitch = Path::new(NSSWITCH_PATH);

    // Capture metadata before reading so any concurrent file write during the
    // read still produces a different stamp on the next reload check.
    let stamp = ReloadStamp::Files(vec![
        FileStamp::from_path(resolv),
        FileStamp::from_path(hosts),
        FileStamp::from_path(nsswitch),
    ]);
    if prev_stamp == Some(&stamp) {
        return Ok(ReloadOutcome::Unchanged);
    }

    let snapshot = load_unix_from_paths(resolv, hosts, nsswitch)?;
    Ok(ReloadOutcome::Updated {
        snapshot: Box::new(snapshot),
        stamp,
    })
}

fn load_unix_from_paths(
    resolv_path: &Path,
    hosts_path: &Path,
    nsswitch_path: &Path,
) -> Result<SystemConfigSnapshot, AioductError> {
    let resolv_bytes = fs::read(resolv_path)?;
    let resolv_text = String::from_utf8_lossy(&resolv_bytes);

    let (hosts, hosts_note) = read_hosts_file_optional(hosts_path);

    let (nss_text, nss_note) = match fs::read(nsswitch_path) {
        Ok(bytes) => (Some(String::from_utf8_lossy(&bytes).into_owned()), None),
        // BSDs (OpenBSD/FreeBSD) and minimal containers commonly omit nsswitch.conf.
        Err(err) if err.kind() == io::ErrorKind::NotFound => (None, None),
        Err(err) => (
            None,
            Some(format!("failed to read {}: {err}", nsswitch_path.display())),
        ),
    };

    let mut snapshot = assemble_unix_snapshot(&resolv_text, hosts, nss_text.as_deref());
    if let Some(note) = hosts_note {
        snapshot.unhandled_policy.notes.push(note);
    }
    if let Some(note) = nss_note {
        snapshot.unhandled_policy.notes.push(note);
    }
    Ok(snapshot)
}
