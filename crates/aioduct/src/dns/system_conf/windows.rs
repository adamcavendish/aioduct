//! Windows OS DNS configuration loader using `windows-sys`
//! (`GetAdaptersAddresses`, registry search lists / NRPT detection, and
//! `%SystemRoot%\System32\drivers\etc\hosts`).

use std::env;
use std::ffi::c_void;
use std::io;
use std::iter;
use std::mem::{align_of, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::ptr;
use std::slice;

use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, ERROR_SUCCESS};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_FRIENDLY_NAME, GAA_FLAG_SKIP_MULTICAST,
    GAA_FLAG_SKIP_UNICAST, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH, IP_ADAPTER_IPV4_ENABLED,
    IP_ADAPTER_IPV6_ENABLED,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RRF_RT_REG_SZ, RegCloseKey, RegGetValueW, RegOpenKeyExW,
    RegQueryInfoKeyW,
};

use super::windows_parse::{
    WindowsAdapterDns, build_windows_search_domains, decode_utf16_nul_terminated,
    extract_windows_name_servers,
};
use super::{ReloadOutcome, ReloadStamp, read_hosts_file_optional};
use crate::AioductError;
use crate::dns::config::{DnsConfig, SystemConfigSnapshot, UnhandledOsPolicy};

const INITIAL_ADAPTER_BUF_BYTES: u32 = 16 * 1024;
const MAX_ADAPTER_BUF_BYTES: u32 = 16 * 1024 * 1024;
const MAX_ADAPTER_RETRIES: usize = 5;
const MAX_LINKED_LIST_NODES: usize = 4096;
const MAX_PWSTR_UNITS: usize = 1024;
const MAX_REGISTRY_VALUE_BYTES: u32 = 64 * 1024;

const GP_DNS_CLIENT_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";
const TCPIP_PARAMS_KEY: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";
const GP_NRPT_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";
const LOCAL_NRPT_KEY: &str =
    r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";

pub(super) fn load_system_conf() -> Result<SystemConfigSnapshot, AioductError> {
    let adapters = load_windows_adapters()?;

    let gp_search = read_registry_string(GP_DNS_CLIENT_KEY, "SearchList");
    let tcpip_search = read_registry_string(TCPIP_PARAMS_KEY, "SearchList");
    let domain = read_registry_string(TCPIP_PARAMS_KEY, "Domain");
    let dhcp_domain = read_registry_string(TCPIP_PARAMS_KEY, "DhcpDomain");

    let config = DnsConfig {
        name_servers: extract_windows_name_servers(&adapters),
        search: build_windows_search_domains(
            gp_search.as_deref(),
            tcpip_search.as_deref(),
            domain.as_deref(),
            dhcp_domain.as_deref(),
            &adapters,
        ),
        ..DnsConfig::default()
    };

    let mut unhandled_policy = UnhandledOsPolicy {
        windows_nrpt_detected: detect_nrpt_policy(),
        ..UnhandledOsPolicy::default()
    };

    let hosts_path = windows_hosts_path();
    let (hosts, hosts_note) = read_hosts_file_optional(&hosts_path);
    if let Some(note) = hosts_note {
        unhandled_policy.notes.push(note);
    }

    Ok(SystemConfigSnapshot {
        config,
        hosts,
        unhandled_policy,
    })
}

pub(super) fn reload_system_conf_if_changed(
    _prev_stamp: Option<&ReloadStamp>,
) -> Result<ReloadOutcome, AioductError> {
    let snapshot = load_system_conf()?;
    Ok(ReloadOutcome::Updated {
        snapshot: Box::new(snapshot),
        stamp: ReloadStamp::AlwaysRefresh,
    })
}

fn load_windows_adapters() -> Result<Vec<WindowsAdapterDns>, AioductError> {
    const {
        assert!(align_of::<IP_ADAPTER_ADDRESSES_LH>() <= align_of::<u64>());
    }

    let flags = GAA_FLAG_SKIP_UNICAST
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_FRIENDLY_NAME;

    let mut requested_bytes = INITIAL_ADAPTER_BUF_BYTES;
    for _ in 0..MAX_ADAPTER_RETRIES {
        if requested_bytes == 0 || requested_bytes > MAX_ADAPTER_BUF_BYTES {
            return Err(AioductError::Io(io::Error::other(format!(
                "GetAdaptersAddresses requested invalid buffer size ({requested_bytes} bytes)"
            ))));
        }

        let word_len = (requested_bytes as usize).div_ceil(size_of::<u64>());
        let mut storage = vec![0u64; word_len];
        let mut buf_len = (word_len * size_of::<u64>()) as u32;

        // SAFETY: `storage` is a writable heap buffer of `buf_len` bytes aligned
        // to `align_of::<u64>()`, which is verified at compile time to satisfy
        // `align_of::<IP_ADAPTER_ADDRESSES_LH>()`. `buf_len` points to valid
        // writable memory for the duration of the call.
        let status = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                flags,
                ptr::null(),
                storage.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut buf_len,
            )
        };

        if status == ERROR_BUFFER_OVERFLOW {
            requested_bytes = buf_len;
            continue;
        }
        if status == ERROR_NO_DATA {
            return Ok(Vec::new());
        }
        if status != ERROR_SUCCESS {
            return Err(AioductError::Io(io::Error::from_raw_os_error(
                status as i32,
            )));
        }

        // SAFETY: `GetAdaptersAddresses` returned `ERROR_SUCCESS` and wrote a
        // valid linked list of `IP_ADAPTER_ADDRESSES_LH` records inside `storage`.
        // Every pointer in the list remains valid until `storage` is dropped.
        let adapters = unsafe { parse_adapter_list(storage.as_ptr().cast()) };
        return Ok(adapters);
    }

    Err(AioductError::Io(io::Error::other(
        "GetAdaptersAddresses buffer kept growing across retries",
    )))
}

/// # Safety
///
/// `head` must be either null or a valid pointer to the start of a linked list
/// populated by a successful `GetAdaptersAddresses` call whose backing buffer
/// remains alive for the entire duration of this function.
unsafe fn parse_adapter_list(
    mut current: *const IP_ADAPTER_ADDRESSES_LH,
) -> Vec<WindowsAdapterDns> {
    let mut adapters = Vec::new();
    let mut visited = 0usize;

    while !current.is_null() && visited < MAX_LINKED_LIST_NODES {
        visited += 1;
        // SAFETY: `current` is non-null and points to a valid `IP_ADAPTER_ADDRESSES_LH`
        // element inside the caller's live `GetAdaptersAddresses` buffer.
        let adapter = unsafe { &*current };

        // SAFETY: `Anonymous1.Anonymous` is the active union view populated by
        // `GetAdaptersAddresses` carrying `Length` and `IfIndex`.
        let v4_index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
        let if_index = if v4_index != 0 {
            v4_index
        } else {
            adapter.Ipv6IfIndex
        };

        let mut dns_servers = Vec::new();
        let mut dns_ptr = adapter.FirstDnsServerAddress.cast_const();
        let mut dns_nodes = 0usize;
        while !dns_ptr.is_null() && dns_nodes < MAX_LINKED_LIST_NODES {
            dns_nodes += 1;
            // SAFETY: `dns_ptr` is non-null and resides inside the live
            // `GetAdaptersAddresses` buffer.
            let dns_entry = unsafe { &*dns_ptr };
            // SAFETY: `dns_entry.Address` was populated by `GetAdaptersAddresses`
            // and points inside the same live buffer.
            if let Some(ip) = unsafe { parse_socket_address(&dns_entry.Address) } {
                dns_servers.push(ip);
            }
            dns_ptr = dns_entry.Next.cast_const();
        }

        // SAFETY: `adapter.DnsSuffix` is either null or a NUL-terminated UTF-16
        // string inside the live `GetAdaptersAddresses` buffer.
        let dns_suffix = unsafe { read_pwstr_bounded(adapter.DnsSuffix) }
            .filter(|suffix| !suffix.trim().is_empty());

        let mut extra_dns_suffixes = Vec::new();
        let mut suffix_ptr = adapter.FirstDnsSuffix.cast_const();
        let mut suffix_nodes = 0usize;
        while !suffix_ptr.is_null() && suffix_nodes < MAX_LINKED_LIST_NODES {
            suffix_nodes += 1;
            // SAFETY: `suffix_ptr` is non-null and resides inside the live
            // `GetAdaptersAddresses` buffer.
            let suffix_entry = unsafe { &*suffix_ptr };
            let decoded = decode_utf16_nul_terminated(&suffix_entry.String);
            if !decoded.trim().is_empty() {
                extra_dns_suffixes.push(decoded);
            }
            suffix_ptr = suffix_entry.Next.cast_const();
        }

        // SAFETY: `Anonymous2.Flags` reads the bitfield flags populated by
        // `GetAdaptersAddresses` (`IP_ADAPTER_IPV4_ENABLED`, `IP_ADAPTER_IPV6_ENABLED`).
        let flags = unsafe { adapter.Anonymous2.Flags };
        let ipv4_metric = if (flags & IP_ADAPTER_IPV4_ENABLED) != 0 {
            adapter.Ipv4Metric
        } else {
            0
        };
        let ipv6_metric = if (flags & IP_ADAPTER_IPV6_ENABLED) != 0 {
            adapter.Ipv6Metric
        } else {
            0
        };

        adapters.push(WindowsAdapterDns {
            is_up: adapter.OperStatus == IfOperStatusUp,
            ipv4_metric,
            ipv6_metric,
            if_index,
            dns_servers,
            dns_suffix,
            extra_dns_suffixes,
        });

        current = adapter.Next.cast_const();
    }

    adapters
}

/// # Safety
///
/// If `socket_addr.lpSockaddr` is non-null, it must be readable for at least
/// `socket_addr.iSockaddrLength` bytes (when positive).
unsafe fn parse_socket_address(socket_addr: &SOCKET_ADDRESS) -> Option<IpAddr> {
    if socket_addr.lpSockaddr.is_null()
        || socket_addr.iSockaddrLength < size_of::<SOCKADDR>() as i32
    {
        return None;
    }

    let raw_ptr = socket_addr.lpSockaddr.cast_const();
    // SAFETY: Non-null and at least `size_of::<SOCKADDR>()` readable bytes were
    // checked above; `read_unaligned` avoids any alignment assumptions.
    let family = unsafe { ptr::read_unaligned(raw_ptr).sa_family };

    if family == AF_INET {
        if socket_addr.iSockaddrLength < size_of::<SOCKADDR_IN>() as i32 {
            return None;
        }
        // SAFETY: `sa_family == AF_INET` and `iSockaddrLength >= size_of::<SOCKADDR_IN>()`.
        let v4 = unsafe { ptr::read_unaligned(raw_ptr.cast::<SOCKADDR_IN>()) };
        // SAFETY: `S_un_b` reads the four raw octets of the IPv4 address.
        let octets = unsafe { v4.sin_addr.S_un.S_un_b };
        return Some(IpAddr::V4(Ipv4Addr::new(
            octets.s_b1,
            octets.s_b2,
            octets.s_b3,
            octets.s_b4,
        )));
    }

    if family == AF_INET6 {
        if socket_addr.iSockaddrLength < size_of::<SOCKADDR_IN6>() as i32 {
            return None;
        }
        // SAFETY: `sa_family == AF_INET6` and `iSockaddrLength >= size_of::<SOCKADDR_IN6>()`.
        let v6 = unsafe { ptr::read_unaligned(raw_ptr.cast::<SOCKADDR_IN6>()) };
        // SAFETY: `u.Byte` reads the 16 raw octets of the IPv6 address.
        let bytes = unsafe { v6.sin6_addr.u.Byte };
        return Some(IpAddr::V6(Ipv6Addr::from(bytes)));
    }

    None
}

/// # Safety
///
/// `ptr` must be either null or point to a valid NUL-terminated UTF-16 string.
unsafe fn read_pwstr_bounded(ptr: *const u16) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    while len < MAX_PWSTR_UNITS {
        // SAFETY: Caller guarantees `ptr` points to a NUL-terminated UTF-16
        // string; scanning stops immediately at the first NUL unit.
        if unsafe { *ptr.add(len) } == 0 {
            break;
        }
        len += 1;
    }
    // SAFETY: All `len` UTF-16 units before the NUL terminator are valid and
    // readable.
    let slice = unsafe { slice::from_raw_parts(ptr, len) };
    Some(String::from_utf16_lossy(slice))
}

fn encode_wide_nul(input: &str) -> Vec<u16> {
    input.encode_utf16().chain(iter::once(0)).collect()
}

fn read_registry_string(subkey: &str, value_name: &str) -> Option<String> {
    let subkey_w = encode_wide_nul(subkey);
    let value_w = encode_wide_nul(value_name);
    // `RRF_RT_REG_SZ` accepts both `REG_SZ` and auto-expanded `REG_EXPAND_SZ`
    // without triggering `ERROR_INVALID_PARAMETER` (unlike pairing
    // `RRF_RT_REG_EXPAND_SZ` without `RRF_NOEXPAND`).
    let flags = RRF_RT_REG_SZ;
    let mut byte_len: u32 = 0;

    // SAFETY: `subkey_w` and `value_w` are NUL-terminated UTF-16 strings, and
    // passing a null data pointer queries the required buffer size into `byte_len`.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey_w.as_ptr(),
            value_w.as_ptr(),
            flags,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut byte_len,
        )
    };
    if status != ERROR_SUCCESS || byte_len == 0 || byte_len > MAX_REGISTRY_VALUE_BYTES {
        return None;
    }

    let unit_len = (byte_len as usize).div_ceil(size_of::<u16>());
    let mut buf = vec![0u16; unit_len];
    let mut out_bytes = (buf.len() * size_of::<u16>()) as u32;

    // SAFETY: `buf` is writable for `out_bytes` bytes and aligned for UTF-16
    // (`u16`); `subkey_w` and `value_w` remain valid NUL-terminated strings.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey_w.as_ptr(),
            value_w.as_ptr(),
            flags,
            ptr::null_mut(),
            buf.as_mut_ptr().cast::<c_void>(),
            &mut out_bytes,
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }

    let units_written = (out_bytes as usize / size_of::<u16>()).min(buf.len());
    Some(decode_utf16_nul_terminated(&buf[..units_written]))
}

struct RegKeyGuard(HKEY);

impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an open registry key handle returned by
            // `RegOpenKeyExW` and is closed exactly once on drop.
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

fn detect_nrpt_policy() -> bool {
    registry_key_has_subkeys(GP_NRPT_KEY) || registry_key_has_subkeys(LOCAL_NRPT_KEY)
}

fn registry_key_has_subkeys(subkey: &str) -> bool {
    let subkey_w = encode_wide_nul(subkey);
    let mut raw_key: HKEY = ptr::null_mut();

    // SAFETY: `subkey_w` is a NUL-terminated UTF-16 string and `raw_key` points
    // to valid writable memory receiving the opened handle.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey_w.as_ptr(),
            0,
            KEY_READ,
            &mut raw_key,
        )
    };
    if status != ERROR_SUCCESS || raw_key.is_null() {
        return false;
    }
    let key = RegKeyGuard(raw_key);

    let mut subkey_count: u32 = 0;
    // SAFETY: `key.0` is a valid open `HKEY` with `KEY_READ` access, and
    // `subkey_count` is a valid writable `u32` pointer; all optional output
    // pointers are null.
    let status = unsafe {
        RegQueryInfoKeyW(
            key.0,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null(),
            &mut subkey_count,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    status == ERROR_SUCCESS && subkey_count > 0
}

fn windows_hosts_path() -> PathBuf {
    let root = env::var_os("SystemRoot")
        .filter(|val| !val.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32")
        .join("drivers")
        .join("etc")
        .join("hosts")
}
