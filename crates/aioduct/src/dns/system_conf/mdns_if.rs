//! Platform network interface and on-link subnet enumeration for Multicast DNS
//! (RFC 6762 §§11, 14).
//!
//! Isolated here so all Sans-IO DNS state machines and transport adapters stay
//! `#![forbid(unsafe_code)]`.

use crate::dns::mdns::MdnsInterfaceSnapshot;

/// Enumerate active (`UP`, multicast-capable, non-loopback) local interfaces
/// and their IPv4/IPv6 on-link subnets for RFC 6762 §14 multi-interface
/// multicast transmission and RFC 6762 §11 unicast source-address checks.
#[cfg_attr(all(not(feature = "dns"), miri), allow(dead_code))]
pub(crate) fn enumerate_mdns_interfaces() -> MdnsInterfaceSnapshot {
    #[cfg(unix)]
    {
        unix_impl::enumerate()
    }
    #[cfg(windows)]
    {
        windows_impl::enumerate()
    }
    #[cfg(not(any(unix, windows)))]
    {
        MdnsInterfaceSnapshot::default()
    }
}

/// Normalize BSD/Apple KAME link-local IPv6 addresses returned by `getifaddrs`,
/// where the kernel embeds the interface scope ID in octets `2..4` of `fe80::`.
///
/// Extracts the embedded scope ID as a fallback when `scope_id == 0` and clears
/// octets `2..4` so downstream prefix checks see a canonical `fe80::` address.
#[cfg(any(
    test,
    feature = "__fuzz",
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
pub(crate) fn normalize_kame_link_local(
    mut octets: [u8; 16],
    mut scope_id: u32,
) -> (std::net::Ipv6Addr, u32) {
    let raw = std::net::Ipv6Addr::from(octets);
    if crate::dns::mdns::is_ipv6_link_local(raw) {
        let embedded = u32::from(u16::from_be_bytes([octets[2], octets[3]]));
        if scope_id == 0 && embedded != 0 {
            scope_id = embedded;
        }
        octets[2] = 0;
        octets[3] = 0;
    }
    (std::net::Ipv6Addr::from(octets), scope_id)
}

#[cfg(unix)]
mod unix_impl {
    use std::ffi::CStr;
    use std::mem::MaybeUninit;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::ptr::{self, NonNull};

    use crate::dns::mdns::{Ipv4Subnet, Ipv6Prefix, MAX_MDNS_INTERFACES, MdnsInterfaceSnapshot};

    /// Upper bound on `ifaddrs` linked-list nodes walked to guard against
    /// corrupted or cyclic kernel lists.
    #[cfg_attr(all(not(feature = "dns"), miri), allow(dead_code))]
    const MAX_IFADDR_NODES: usize = 4096;

    /// Upper bound on total collected subnet records per IP family.
    #[cfg_attr(all(not(feature = "dns"), miri), allow(dead_code))]
    const MAX_SUBNETS_PER_FAMILY: usize = MAX_MDNS_INTERFACES * 4;

    /// Upper bound on cached `(interface_name, if_index)` entries during a
    /// single `getifaddrs` walk.
    #[cfg_attr(all(not(feature = "dns"), miri), allow(dead_code))]
    const MAX_IF_INDEX_CACHE: usize = 128;

    #[cfg_attr(all(not(feature = "dns"), miri), allow(dead_code))]
    struct IfAddrsGuard(NonNull<libc::ifaddrs>);

    impl Drop for IfAddrsGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` is a non-null pointer returned by a successful
            // `libc::getifaddrs` call and is freed exactly once on drop.
            unsafe {
                libc::freeifaddrs(self.0.as_ptr());
            }
        }
    }

    #[cfg_attr(all(not(feature = "dns"), miri), allow(dead_code))]
    pub(super) fn enumerate() -> MdnsInterfaceSnapshot {
        let mut head = MaybeUninit::<*mut libc::ifaddrs>::uninit();
        // SAFETY: `head.as_mut_ptr()` is a valid writable `*mut *mut libc::ifaddrs`.
        // On a `0` return, POSIX `getifaddrs` writes either NULL or the head of
        // a kernel-allocated `ifaddrs` linked list into `head`.
        if unsafe { libc::getifaddrs(head.as_mut_ptr()) } != 0 {
            return MdnsInterfaceSnapshot::default();
        }
        // SAFETY: `libc::getifaddrs` returned `0`, initializing `head`.
        let Some(head_ptr) = NonNull::new(unsafe { head.assume_init() }) else {
            return MdnsInterfaceSnapshot::default();
        };
        let _guard = IfAddrsGuard(head_ptr);

        let mut snapshot = MdnsInterfaceSnapshot::default();
        let mut if_index_cache: Vec<(Vec<u8>, u32)> = Vec::new();
        let mut current = Some(head_ptr);
        let mut visited = 0usize;

        while let Some(node_ptr) = current {
            if visited >= MAX_IFADDR_NODES || !node_ptr.as_ptr().is_aligned() {
                break;
            }
            visited += 1;
            // SAFETY: `node_ptr` is non-null (`NonNull`), aligned for
            // `libc::ifaddrs`, and points to a live node inside the `getifaddrs`
            // allocation held by `_guard`.
            let ifa = unsafe { node_ptr.as_ref() };
            current = NonNull::new(ifa.ifa_next);

            let flags = ifa.ifa_flags;
            let up = (flags & (libc::IFF_UP as u32)) != 0;
            let running = (flags & (libc::IFF_RUNNING as u32)) != 0;
            let multicast = (flags & (libc::IFF_MULTICAST as u32)) != 0;
            let loopback = (flags & (libc::IFF_LOOPBACK as u32)) != 0;
            let point_to_point = (flags & (libc::IFF_POINTOPOINT as u32)) != 0;
            if !up || !running || !multicast || loopback || point_to_point || ifa.ifa_addr.is_null()
            {
                continue;
            }

            // SAFETY: `ifa.ifa_addr` is non-null and resides inside the live
            // `getifaddrs` allocation held by `_guard`.
            let Some((family, addr_len_ok_v4, addr_len_ok_v6)) =
                (unsafe { sockaddr_platform::inspect_sockaddr_header(ifa.ifa_addr) })
            else {
                continue;
            };

            if family == libc::AF_INET {
                if !addr_len_ok_v4 || snapshot.ipv4.len() >= MAX_SUBNETS_PER_FAMILY {
                    continue;
                }
                // SAFETY: `sa_family == AF_INET` and (on BSD/Apple)
                // `sa_len >= size_of::<libc::sockaddr_in>()`, so `ifa.ifa_addr`
                // is readable for `size_of::<libc::sockaddr_in>()` bytes.
                let sin = unsafe { ptr::read_unaligned(ifa.ifa_addr.cast::<libc::sockaddr_in>()) };
                let addr = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
                if addr.is_unspecified() || addr.is_loopback() || addr.is_multicast() {
                    continue;
                }
                // SAFETY: `ifa.ifa_netmask` is either null or points to a valid
                // netmask `sockaddr` in the same `getifaddrs` allocation.
                let prefix_len =
                    unsafe { sockaddr_platform::extract_v4_prefix_len(ifa.ifa_netmask) }
                        .unwrap_or(32);
                // SAFETY: `ifa.ifa_name` is either null or a valid NUL-terminated
                // C string inside the live `getifaddrs` allocation.
                let if_index = unsafe { lookup_if_index_cached(ifa.ifa_name, &mut if_index_cache) };
                let entry = Ipv4Subnet {
                    addr,
                    prefix_len,
                    if_index,
                    ipv6_scope_id: if_index,
                };
                if !snapshot.ipv4.contains(&entry) {
                    snapshot.ipv4.push(entry);
                }
            } else if family == libc::AF_INET6 {
                if !addr_len_ok_v6 || snapshot.ipv6.len() >= MAX_SUBNETS_PER_FAMILY {
                    continue;
                }
                // SAFETY: `sa_family == AF_INET6` and (on BSD/Apple)
                // `sa_len >= size_of::<libc::sockaddr_in6>()`, so `ifa.ifa_addr`
                // is readable for `size_of::<libc::sockaddr_in6>()` bytes.
                let sin6 =
                    unsafe { ptr::read_unaligned(ifa.ifa_addr.cast::<libc::sockaddr_in6>()) };
                let octets = sin6.sin6_addr.s6_addr;
                let scope_id = sin6.sin6_scope_id;
                let raw_addr = Ipv6Addr::from(octets);
                if raw_addr.is_unspecified() || raw_addr.is_loopback() || raw_addr.is_multicast() {
                    continue;
                }
                let (addr, scope_id) = sockaddr_platform::normalize_v6_addr(octets, scope_id);

                let if_index = if scope_id != 0 {
                    scope_id
                } else {
                    // SAFETY: `ifa.ifa_name` is either null or a valid
                    // NUL-terminated C string inside the live `getifaddrs`
                    // allocation.
                    unsafe { lookup_if_index_cached(ifa.ifa_name, &mut if_index_cache) }
                };
                // Fail closed to `/128` when `ifa_netmask` is null, `/0`, or
                // non-contiguous (`fe80::/10` is accepted independently by
                // `is_ipv6_link_local`), matching IPv4's `/32` fallback.
                // SAFETY: `ifa.ifa_netmask` is either null or points to a valid
                // netmask `sockaddr` in the same `getifaddrs` allocation.
                let prefix_len =
                    unsafe { sockaddr_platform::extract_v6_prefix_len(ifa.ifa_netmask) }
                        .unwrap_or(128);
                let entry = Ipv6Prefix {
                    addr,
                    prefix_len,
                    if_index,
                };
                if !snapshot.ipv6.contains(&entry) {
                    snapshot.ipv6.push(entry);
                }
            }
        }

        snapshot
    }

    /// Resolve `name` to its Unix interface index, memoizing across addresses
    /// belonging to the same interface during one `getifaddrs` walk.
    ///
    /// # Safety
    ///
    /// `name` must be null or a valid, readable, NUL-terminated C string
    /// remaining live for the duration of this call.
    #[cfg_attr(all(not(feature = "dns"), miri), allow(dead_code))]
    unsafe fn lookup_if_index_cached(
        name: *const libc::c_char,
        cache: &mut Vec<(Vec<u8>, u32)>,
    ) -> u32 {
        if name.is_null() {
            return 0;
        }
        // SAFETY: Caller guarantees `name` is a non-null NUL-terminated C string.
        let bytes = unsafe { CStr::from_ptr(name) }.to_bytes();
        if let Some((_, idx)) = cache.iter().find(|(cached, _)| cached.as_slice() == bytes) {
            return *idx;
        }
        // SAFETY: Caller guarantees `name` is a valid NUL-terminated C string.
        let idx = unsafe { libc::if_nametoindex(name) };
        if cache.len() < MAX_IF_INDEX_CACHE {
            cache.push((bytes.to_vec(), idx));
        }
        idx
    }

    #[cfg(test)]
    pub(super) use sockaddr_platform::{extract_v4_prefix_len, extract_v6_prefix_len};

    /// BSD/Apple `sockaddr` decoding helpers (with `sa_len` compressed
    /// netmasks and KAME embedded link-local IPv6 scope IDs).
    #[cfg(any(
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    mod sockaddr_platform {
        use std::mem::{offset_of, size_of};
        use std::net::{Ipv4Addr, Ipv6Addr};
        use std::ptr;

        use crate::dns::mdns::{contiguous_v4_prefix_len, contiguous_v6_prefix_len};

        #[cfg_attr(all(not(feature = "dns"), miri), allow(dead_code))]
        pub(super) fn normalize_v6_addr(octets: [u8; 16], scope_id: u32) -> (Ipv6Addr, u32) {
            super::super::normalize_kame_link_local(octets, scope_id)
        }

        /// Inspect `sa_family` and validate `sa_len` before reading full
        /// `sockaddr_in` or `sockaddr_in6` structures.
        ///
        /// # Safety
        ///
        /// `addr` must be non-null and point to a valid BSD/Apple OS `sockaddr`
        /// inside a live `getifaddrs` allocation.
        #[cfg_attr(all(not(feature = "dns"), miri), allow(dead_code))]
        pub(super) unsafe fn inspect_sockaddr_header(
            addr: *const libc::sockaddr,
        ) -> Option<(i32, bool, bool)> {
            const {
                assert!(offset_of!(libc::sockaddr, sa_len) == 0);
            }
            let sa_fam_off = offset_of!(libc::sockaddr, sa_family);
            let fam_end = sa_fam_off + size_of::<libc::sa_family_t>();
            // SAFETY: On BSD/Apple every `sockaddr` begins at offset 0 with a
            // 1-byte `sa_len` field (asserted above); reading only that byte
            // never overreads a short routing-socket allocation.
            let sa_len = usize::from(unsafe { ptr::read(addr.cast::<u8>()) });
            if sa_len < fam_end {
                return None;
            }
            // SAFETY: `sa_len >= sa_fam_off + size_of::<sa_family_t>()`, so
            // `sa_family` lies completely within the valid allocation.
            let family = unsafe {
                ptr::read_unaligned(
                    addr.cast::<u8>()
                        .add(sa_fam_off)
                        .cast::<libc::sa_family_t>(),
                )
            };
            Some((
                i32::from(family),
                sa_len >= size_of::<libc::sockaddr_in>(),
                sa_len >= size_of::<libc::sockaddr_in6>(),
            ))
        }

        /// Copy up to `N` bytes of a potentially BSD-compressed `ifa_netmask`
        /// `sockaddr` into a zero-padded `[u8; N]` buffer without ever reading
        /// past `sa_len` bytes.
        ///
        /// Returns `None` when `sa_len == 0` or when `sa_family` is present
        /// (`sa_len >= sa_fam_end`), non-zero, and differs from
        /// `expected_family`.
        ///
        /// # Safety
        ///
        /// `netmask` must be non-null and readable for at least `1` byte
        /// (holding `sa_len` at offset 0), and readable for at least `sa_len`
        /// bytes total.
        unsafe fn copy_bsd_sockaddr_bytes<const N: usize>(
            netmask: *const libc::sockaddr,
            expected_family: libc::sa_family_t,
        ) -> Option<[u8; N]> {
            const {
                assert!(offset_of!(libc::sockaddr, sa_len) == 0);
            }
            // SAFETY: Caller guarantees `netmask` is readable for at least the
            // 1-byte `sa_len` prefix at offset 0 (asserted above); reading a
            // single byte avoids dereferencing a full 16-byte `libc::sockaddr`
            // on compressed routing-socket masks.
            let sa_len = usize::from(unsafe { ptr::read(netmask.cast::<u8>()) });
            if sa_len == 0 {
                return None;
            }
            let copy_len = sa_len.min(N);
            let mut buf = [0u8; N];
            // SAFETY: `netmask` is readable for `sa_len >= copy_len` bytes, and
            // `buf` is a disjoint stack array of `N >= copy_len` bytes.
            unsafe {
                ptr::copy_nonoverlapping(netmask.cast::<u8>(), buf.as_mut_ptr(), copy_len);
            }
            let sa_fam_off = offset_of!(libc::sockaddr, sa_family);
            let fam_end = sa_fam_off + size_of::<libc::sa_family_t>();
            if copy_len >= fam_end {
                // SAFETY: `copy_len >= fam_end <= N`, so `sa_family` bytes in
                // `buf` are initialized and readable.
                let family = unsafe {
                    ptr::read_unaligned(buf.as_ptr().add(sa_fam_off).cast::<libc::sa_family_t>())
                };
                if family != 0 && family != expected_family {
                    return None;
                }
            }
            Some(buf)
        }

        /// Extract a contiguous IPv4 prefix length from `netmask`.
        ///
        /// # Safety
        ///
        /// `netmask` must be null or a valid BSD/Apple `libc::sockaddr` pointer
        /// from a live `getifaddrs` result with at least `max(1, sa_len)`
        /// readable bytes.
        pub(in super::super) unsafe fn extract_v4_prefix_len(
            netmask: *const libc::sockaddr,
        ) -> Option<u8> {
            if netmask.is_null() {
                return None;
            }
            // SAFETY: Caller upholds `copy_bsd_sockaddr_bytes` preconditions.
            let buf = unsafe {
                copy_bsd_sockaddr_bytes::<{ size_of::<libc::sockaddr_in>() }>(
                    netmask,
                    libc::AF_INET as libc::sa_family_t,
                )?
            };
            let addr_off = offset_of!(libc::sockaddr_in, sin_addr);
            let octets: [u8; 4] = buf.get(addr_off..addr_off + 4)?.try_into().ok()?;
            contiguous_v4_prefix_len(Ipv4Addr::from(octets))
        }

        /// Extract a contiguous IPv6 prefix length from `netmask`.
        ///
        /// # Safety
        ///
        /// `netmask` must be null or a valid BSD/Apple `libc::sockaddr` pointer
        /// from a live `getifaddrs` result with at least `max(1, sa_len)`
        /// readable bytes.
        pub(in super::super) unsafe fn extract_v6_prefix_len(
            netmask: *const libc::sockaddr,
        ) -> Option<u8> {
            if netmask.is_null() {
                return None;
            }
            // SAFETY: Caller upholds `copy_bsd_sockaddr_bytes` preconditions.
            let buf = unsafe {
                copy_bsd_sockaddr_bytes::<{ size_of::<libc::sockaddr_in6>() }>(
                    netmask,
                    libc::AF_INET6 as libc::sa_family_t,
                )?
            };
            let addr_off = offset_of!(libc::sockaddr_in6, sin6_addr);
            let octets: [u8; 16] = buf.get(addr_off..addr_off + 16)?.try_into().ok()?;
            contiguous_v6_prefix_len(Ipv6Addr::from(octets))
        }
    }

    /// Non-BSD Unix (Linux, Android, Solaris, etc.) `sockaddr` decoding helpers.
    #[cfg(not(any(
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    )))]
    mod sockaddr_platform {
        use std::mem::offset_of;
        use std::net::{Ipv4Addr, Ipv6Addr};
        use std::ptr;

        use crate::dns::mdns::{contiguous_v4_prefix_len, contiguous_v6_prefix_len};

        #[cfg_attr(all(not(feature = "dns"), miri), allow(dead_code))]
        pub(super) fn normalize_v6_addr(octets: [u8; 16], scope_id: u32) -> (Ipv6Addr, u32) {
            (Ipv6Addr::from(octets), scope_id)
        }

        /// Read `sa_family` from a non-null `libc::sockaddr` using an unaligned
        /// load to avoid alignment UB on packed kernel `sockaddr` buffers.
        ///
        /// # Safety
        ///
        /// `addr` must be non-null and readable for at least
        /// `offset_of!(libc::sockaddr, sa_family) + size_of::<libc::sa_family_t>()`
        /// initialized bytes.
        unsafe fn read_sa_family(addr: *const libc::sockaddr) -> i32 {
            // SAFETY: Caller guarantees `addr` is non-null and readable for
            // `sa_family`; `read_unaligned` imposes no alignment requirement.
            let family = unsafe {
                ptr::read_unaligned(
                    addr.cast::<u8>()
                        .add(offset_of!(libc::sockaddr, sa_family))
                        .cast::<libc::sa_family_t>(),
                )
            };
            i32::from(family)
        }

        /// Inspect `sa_family` on non-BSD Unix targets.
        ///
        /// # Safety
        ///
        /// `addr` must be non-null and point to a valid OS `sockaddr` inside a
        /// live `getifaddrs` allocation.
        #[cfg_attr(all(not(feature = "dns"), miri), allow(dead_code))]
        pub(super) unsafe fn inspect_sockaddr_header(
            addr: *const libc::sockaddr,
        ) -> Option<(i32, bool, bool)> {
            // SAFETY: Caller guarantees `addr` is a non-null OS `sockaddr`.
            Some((unsafe { read_sa_family(addr) }, true, true))
        }

        /// Extract a contiguous IPv4 prefix length from `netmask`.
        ///
        /// # Safety
        ///
        /// `netmask` must be null or a valid `libc::sockaddr` pointer from a
        /// live `getifaddrs` result (holding a full `sockaddr_in` whenever
        /// `sa_family == AF_INET`).
        pub(in super::super) unsafe fn extract_v4_prefix_len(
            netmask: *const libc::sockaddr,
        ) -> Option<u8> {
            if netmask.is_null() {
                return None;
            }
            // SAFETY: `netmask` is non-null and readable for `sa_family`.
            if unsafe { read_sa_family(netmask) } != libc::AF_INET {
                return None;
            }
            // SAFETY: `sa_family == AF_INET`, so `netmask` points to a complete
            // `libc::sockaddr_in`.
            let sin = unsafe { ptr::read_unaligned(netmask.cast::<libc::sockaddr_in>()) };
            contiguous_v4_prefix_len(Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes()))
        }

        /// Extract a contiguous IPv6 prefix length from `netmask`.
        ///
        /// # Safety
        ///
        /// `netmask` must be null or a valid `libc::sockaddr` pointer from a
        /// live `getifaddrs` result (holding a full `sockaddr_in6` whenever
        /// `sa_family == AF_INET6`).
        pub(in super::super) unsafe fn extract_v6_prefix_len(
            netmask: *const libc::sockaddr,
        ) -> Option<u8> {
            if netmask.is_null() {
                return None;
            }
            // SAFETY: `netmask` is non-null and readable for `sa_family`.
            if unsafe { read_sa_family(netmask) } != libc::AF_INET6 {
                return None;
            }
            // SAFETY: `sa_family == AF_INET6`, so `netmask` points to a complete
            // `libc::sockaddr_in6`.
            let sin6 = unsafe { ptr::read_unaligned(netmask.cast::<libc::sockaddr_in6>()) };
            contiguous_v6_prefix_len(Ipv6Addr::from(sin6.sin6_addr.s6_addr))
        }
    }
}

#[cfg(windows)]
#[cfg_attr(all(not(feature = "dns"), miri), allow(dead_code))]
mod windows_impl {
    use std::net::IpAddr;

    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_INCLUDE_PREFIX, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_FRIENDLY_NAME, GAA_FLAG_SKIP_MULTICAST, IF_TYPE_PPP,
        IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, IP_ADAPTER_ADDRESSES_LH,
        IP_ADAPTER_IPV6_ENABLED, IP_ADAPTER_NO_MULTICAST, IP_ADAPTER_PREFIX_XP,
        IP_ADAPTER_UNICAST_ADDRESS_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{IpDadStateDeprecated, IpDadStatePreferred};

    use super::super::windows_ffi::{
        MAX_LINKED_LIST_NODES, fetch_adapter_addresses_buf, parse_raw_sockaddr, walk_linked_list,
    };
    use crate::dns::mdns::{Ipv4Subnet, Ipv6Prefix, MAX_MDNS_INTERFACES, MdnsInterfaceSnapshot};

    const MAX_SUBNETS_PER_FAMILY: usize = MAX_MDNS_INTERFACES * 4;

    pub(super) fn enumerate() -> MdnsInterfaceSnapshot {
        let flags = GAA_FLAG_INCLUDE_PREFIX
            | GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST
            | GAA_FLAG_SKIP_DNS_SERVER
            | GAA_FLAG_SKIP_FRIENDLY_NAME;
        let Ok(Some(storage)) = fetch_adapter_addresses_buf(flags) else {
            return MdnsInterfaceSnapshot::default();
        };

        let mut snapshot = MdnsInterfaceSnapshot::default();
        let head = storage.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let next_adapter = |adapter: &IP_ADAPTER_ADDRESSES_LH| adapter.Next.cast_const();
        let visit_adapter = |adapter: &IP_ADAPTER_ADDRESSES_LH| {
            if adapter.OperStatus != IfOperStatusUp
                || adapter.IfType == IF_TYPE_SOFTWARE_LOOPBACK
                || adapter.IfType == IF_TYPE_TUNNEL
                || adapter.IfType == IF_TYPE_PPP
            {
                return;
            }
            // SAFETY: `Anonymous2.Flags` is the active union field written
            // by `GetAdaptersAddresses`.
            let adapter_flags = unsafe { adapter.Anonymous2.Flags };
            if (adapter_flags & IP_ADAPTER_NO_MULTICAST) != 0 {
                return;
            }
            // SAFETY: `Anonymous1.Anonymous.IfIndex` is the active union
            // field written by `GetAdaptersAddresses`.
            let v4_if_index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
            let v6_if_index = adapter.Ipv6IfIndex;
            let ipv6_enabled = (adapter_flags & IP_ADAPTER_IPV6_ENABLED) != 0 && v6_if_index != 0;
            let mut adapter_has_usable_v6 = false;

            let next_unicast = |entry: &IP_ADAPTER_UNICAST_ADDRESS_LH| entry.Next.cast_const();
            let visit_unicast = |entry: &IP_ADAPTER_UNICAST_ADDRESS_LH| {
                // Skip Invalid, Tentative, and Duplicate addresses so unusable
                // addresses are never selected as `IP_MULTICAST_IF` egress or
                // trusted for local-link checks.
                if entry.DadState != IpDadStatePreferred && entry.DadState != IpDadStateDeprecated {
                    return;
                }
                // SAFETY: `entry.Address` resides inside the live
                // `GetAdaptersAddresses` buffer held by `storage` (valid for
                // `iSockaddrLength` initialized bytes when positive), and
                // `windows_ffi`'s compile-time assertions guarantee exact
                // layout equivalence between `RawSockAddr*` and WinSock
                // `SOCKADDR*`.
                let Some(ip) = (unsafe {
                    parse_raw_sockaddr(
                        entry.Address.lpSockaddr.cast::<u8>().cast_const(),
                        entry.Address.iSockaddrLength,
                    )
                }) else {
                    return;
                };
                match ip {
                    IpAddr::V4(addr) => {
                        // Require `IpDadStatePreferred` for IPv4 so a
                        // deprecated address never overrides a preferred
                        // address during `ipv4_egress_addrs` selection.
                        if entry.DadState != IpDadStatePreferred
                            || snapshot.ipv4.len() >= MAX_SUBNETS_PER_FAMILY
                            || addr.is_unspecified()
                            || addr.is_loopback()
                            || addr.is_multicast()
                        {
                            return;
                        }
                        // Fail closed to `/32` when Windows reports `0` or
                        // `255` (`IP_PREFIX_LENGTH_UNKNOWN`), matching Unix.
                        let prefix_len = if (1..=32).contains(&entry.OnLinkPrefixLength) {
                            entry.OnLinkPrefixLength
                        } else {
                            32
                        };
                        let sub = Ipv4Subnet {
                            addr,
                            prefix_len,
                            if_index: v4_if_index,
                            ipv6_scope_id: if ipv6_enabled { v6_if_index } else { 0 },
                        };
                        if !snapshot.ipv4.contains(&sub) {
                            snapshot.ipv4.push(sub);
                        }
                    }
                    IpAddr::V6(addr) => {
                        if !ipv6_enabled
                            || snapshot.ipv6.len() >= MAX_SUBNETS_PER_FAMILY
                            || addr.is_unspecified()
                            || addr.is_loopback()
                            || addr.is_multicast()
                        {
                            return;
                        }
                        adapter_has_usable_v6 = true;
                        // Fail closed to `/128` when Windows reports `0` or
                        // `255` (`IP_PREFIX_LENGTH_UNKNOWN`), matching Unix.
                        let prefix_len = if (1..=128).contains(&entry.OnLinkPrefixLength) {
                            entry.OnLinkPrefixLength
                        } else {
                            128
                        };
                        let prefix = Ipv6Prefix {
                            addr,
                            prefix_len,
                            if_index: v6_if_index,
                        };
                        if !snapshot.ipv6.contains(&prefix) {
                            snapshot.ipv6.push(prefix);
                        }
                    }
                }
            };
            // SAFETY: Every reachable `FirstUnicastAddress` node resides in
            // the live `storage` buffer for the duration of this call.
            unsafe {
                walk_linked_list(
                    adapter.FirstUnicastAddress.cast_const(),
                    MAX_LINKED_LIST_NODES,
                    next_unicast,
                    visit_unicast,
                );
            }

            // RFC 6762 §11: collect RA-learned on-link IPv6 prefixes exposed via
            // `GAA_FLAG_INCLUDE_PREFIX` / `FirstPrefix` ONLY when IPv6 is
            // enabled (`IP_ADAPTER_IPV6_ENABLED`, non-zero `Ipv6IfIndex`) and
            // the adapter has at least one usable unicast IPv6 address (since
            // `IP_ADAPTER_PREFIX_XP` carries no `DadState`).
            if ipv6_enabled && adapter_has_usable_v6 {
                let next_prefix = |entry: &IP_ADAPTER_PREFIX_XP| entry.Next.cast_const();
                let visit_prefix = |entry: &IP_ADAPTER_PREFIX_XP| {
                    if snapshot.ipv6.len() >= MAX_SUBNETS_PER_FAMILY
                        || !(1..=128).contains(&entry.PrefixLength)
                    {
                        return;
                    }
                    // SAFETY: `entry.Address` resides inside the live
                    // `GetAdaptersAddresses` buffer held by `storage` (valid for
                    // `iSockaddrLength` initialized bytes when positive), and
                    // `windows_ffi`'s compile-time assertions guarantee exact
                    // layout equivalence between `RawSockAddr*` and WinSock
                    // `SOCKADDR*`.
                    let Some(IpAddr::V6(addr)) = (unsafe {
                        parse_raw_sockaddr(
                            entry.Address.lpSockaddr.cast::<u8>().cast_const(),
                            entry.Address.iSockaddrLength,
                        )
                    }) else {
                        return;
                    };
                    if addr.is_unspecified() || addr.is_loopback() || addr.is_multicast() {
                        return;
                    }
                    let prefix = Ipv6Prefix {
                        addr,
                        prefix_len: entry.PrefixLength as u8,
                        if_index: v6_if_index,
                    };
                    if !snapshot.ipv6.contains(&prefix) {
                        snapshot.ipv6.push(prefix);
                    }
                };
                // SAFETY: Every reachable `FirstPrefix` node resides in the live
                // `storage` buffer for the duration of this call.
                unsafe {
                    walk_linked_list(
                        adapter.FirstPrefix.cast_const(),
                        MAX_LINKED_LIST_NODES,
                        next_prefix,
                        visit_prefix,
                    );
                }
            }
        };
        // SAFETY: Every reachable `IP_ADAPTER_ADDRESSES_LH` node resides in
        // the live `storage` buffer (guaranteed `>= size_of::<IP_ADAPTER_ADDRESSES_LH>()`
        // bytes by `fetch_adapter_addresses_buf`) for the duration of this call.
        unsafe {
            walk_linked_list(head, MAX_LINKED_LIST_NODES, next_adapter, visit_adapter);
        }
        snapshot
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;
    #[cfg(unix)]
    use std::ptr;

    use super::*;

    #[cfg(not(miri))]
    #[test]
    fn enumerate_mdns_interfaces_returns_valid_non_loopback_entries() {
        let snapshot = enumerate_mdns_interfaces();
        for sub in &snapshot.ipv4 {
            assert!(!sub.addr.is_unspecified());
            assert!(!sub.addr.is_loopback());
            assert!(!sub.addr.is_multicast());
            assert!((1..=32).contains(&sub.prefix_len));
        }
        for prefix in &snapshot.ipv6 {
            assert!(!prefix.addr.is_unspecified());
            assert!(!prefix.addr.is_loopback());
            assert!(!prefix.addr.is_multicast());
            assert!((1..=128).contains(&prefix.prefix_len));
        }
    }

    #[test]
    fn normalize_kame_link_local_extracts_embedded_scope_and_clears_bytes() {
        // KAME-encoded `fe80::1%5` -> octets 2..4 = 0x00, 0x05.
        let mut octets = "fe80::1234".parse::<Ipv6Addr>().unwrap().octets();
        octets[2] = 0x00;
        octets[3] = 0x05;
        let (addr, scope) = normalize_kame_link_local(octets, 0);
        assert_eq!(addr, "fe80::1234".parse::<Ipv6Addr>().unwrap());
        assert_eq!(scope, 5);

        // Explicit non-zero `sin6_scope_id` wins over embedded scope while still
        // clearing KAME bytes 2..4.
        let (addr2, scope2) = normalize_kame_link_local(octets, 9);
        assert_eq!(addr2, "fe80::1234".parse::<Ipv6Addr>().unwrap());
        assert_eq!(scope2, 9);

        // Global unicast addresses with non-zero bytes 2..4 are untouched.
        let global = "2001:0db8::1".parse::<Ipv6Addr>().unwrap();
        let (addr3, scope3) = normalize_kame_link_local(global.octets(), 0);
        assert_eq!(addr3, global);
        assert_eq!(scope3, 0);
    }

    #[cfg(unix)]
    #[test]
    fn unix_netmask_extractors_handle_null_misaligned_and_compressed_sockaddrs() {
        // SAFETY: Null pointers are explicitly handled and return `None`.
        assert_eq!(
            unsafe { unix_impl::extract_v4_prefix_len(ptr::null()) },
            None
        );
        // SAFETY: Null pointers are explicitly handled and return `None`.
        assert_eq!(
            unsafe { unix_impl::extract_v6_prefix_len(ptr::null()) },
            None
        );

        #[cfg(any(
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        ))]
        {
            // 1. Minimal 1-byte allocation with `sa_len == 0` -> None without
            //    ever reading past byte 0 (verified under Miri!).
            let zero_len: [u8; 1] = [0];
            // SAFETY: `zero_len` holds 1 initialized byte (`sa_len == 0`).
            assert_eq!(
                unsafe {
                    unix_impl::extract_v4_prefix_len(zero_len.as_ptr().cast::<libc::sockaddr>())
                },
                None
            );
            // SAFETY: `zero_len` holds 1 initialized byte (`sa_len == 0`).
            assert_eq!(
                unsafe {
                    unix_impl::extract_v6_prefix_len(zero_len.as_ptr().cast::<libc::sockaddr>())
                },
                None
            );

            // 2. Minimal 1-byte allocation with `sa_len == 1` -> zero-padded
            //    mask -> None without overreading past byte 0.
            let one_len: [u8; 1] = [1];
            // SAFETY: `one_len` holds 1 initialized byte matching `sa_len == 1`.
            assert_eq!(
                unsafe {
                    unix_impl::extract_v4_prefix_len(one_len.as_ptr().cast::<libc::sockaddr>())
                },
                None
            );

            // 3. Compressed BSD IPv4 `/24` netmask (`sa_len == 7`, `sa_family == 0`,
            //    misaligned at +1 byte offset).
            let v4_off = std::mem::offset_of!(libc::sockaddr_in, sin_addr);
            let mut v4_misaligned = vec![0xAAu8; 1 + v4_off + 3];
            v4_misaligned[1] = (v4_off + 3) as u8; // sa_len = 7
            v4_misaligned[2] = 0; // sa_family = 0 (BSD compressed netmask)
            v4_misaligned[1 + v4_off] = 255;
            v4_misaligned[1 + v4_off + 1] = 255;
            v4_misaligned[1 + v4_off + 2] = 255;
            // SAFETY: `v4_misaligned[1..]` holds exactly `sa_len` initialized bytes.
            assert_eq!(
                unsafe {
                    unix_impl::extract_v4_prefix_len(
                        v4_misaligned.as_ptr().add(1).cast::<libc::sockaddr>(),
                    )
                },
                Some(24)
            );

            // 4. Wrong non-zero `sa_family` (AF_INET6 passed to v4 extractor) -> None.
            v4_misaligned[2] = libc::AF_INET6 as u8;
            // SAFETY: `v4_misaligned[1..]` holds `sa_len` initialized bytes.
            assert_eq!(
                unsafe {
                    unix_impl::extract_v4_prefix_len(
                        v4_misaligned.as_ptr().add(1).cast::<libc::sockaddr>(),
                    )
                },
                None
            );

            // 5. Compressed BSD IPv6 `/64` netmask (`sa_len == 16` < 28,
            //    misaligned at +1 byte offset).
            let v6_off = std::mem::offset_of!(libc::sockaddr_in6, sin6_addr);
            let mut v6_misaligned = vec![0x55u8; 1 + v6_off + 8];
            v6_misaligned[1] = (v6_off + 8) as u8;
            v6_misaligned[2] = 0;
            for b in &mut v6_misaligned[1 + v6_off..1 + v6_off + 8] {
                *b = 0xFF;
            }
            // SAFETY: `v6_misaligned[1..]` holds exactly `sa_len` initialized bytes.
            assert_eq!(
                unsafe {
                    unix_impl::extract_v6_prefix_len(
                        v6_misaligned.as_ptr().add(1).cast::<libc::sockaddr>(),
                    )
                },
                Some(64)
            );

            // 6. Non-contiguous full-size mask -> None.
            let mut non_contig = [0u8; std::mem::size_of::<libc::sockaddr_in>()];
            non_contig[0] = std::mem::size_of::<libc::sockaddr_in>() as u8;
            non_contig[1] = libc::AF_INET as u8;
            non_contig[v4_off] = 255;
            non_contig[v4_off + 1] = 0;
            non_contig[v4_off + 2] = 255;
            // SAFETY: `non_contig` is a complete initialized `sockaddr_in` buffer.
            assert_eq!(
                unsafe {
                    unix_impl::extract_v4_prefix_len(non_contig.as_ptr().cast::<libc::sockaddr>())
                },
                None
            );
        }

        #[cfg(not(any(
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        )))]
        {
            // SAFETY: `libc::sockaddr_in` is a C POD struct valid for all-zero bits.
            let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_addr.s_addr = u32::from_ne_bytes([255, 255, 255, 0]);
            let mut padded = [0u8; std::mem::size_of::<libc::sockaddr_in>() + 1];
            // SAFETY: `sin` and `padded[1..]` are non-overlapping and hold
            // `size_of::<libc::sockaddr_in>()` initialized bytes at a 1-byte offset.
            unsafe {
                ptr::copy_nonoverlapping(
                    (&raw const sin).cast::<u8>(),
                    padded.as_mut_ptr().add(1),
                    std::mem::size_of::<libc::sockaddr_in>(),
                );
                assert_eq!(
                    unix_impl::extract_v4_prefix_len(
                        padded.as_ptr().add(1).cast::<libc::sockaddr>()
                    ),
                    Some(24)
                );
            }

            // SAFETY: `libc::sockaddr_in6` is a C POD struct valid for all-zero bits.
            let mut sin6: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_addr.s6_addr[..8].fill(0xFF);
            let mut padded6 = [0u8; std::mem::size_of::<libc::sockaddr_in6>() + 1];
            // SAFETY: `sin6` and `padded6[1..]` are non-overlapping and hold
            // `size_of::<libc::sockaddr_in6>()` initialized bytes at a 1-byte offset.
            unsafe {
                ptr::copy_nonoverlapping(
                    (&raw const sin6).cast::<u8>(),
                    padded6.as_mut_ptr().add(1),
                    std::mem::size_of::<libc::sockaddr_in6>(),
                );
                assert_eq!(
                    unix_impl::extract_v6_prefix_len(
                        padded6.as_ptr().add(1).cast::<libc::sockaddr>()
                    ),
                    Some(64)
                );
            }
        }
    }
}
