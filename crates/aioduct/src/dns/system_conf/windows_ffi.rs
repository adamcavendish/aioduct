//! Isolated raw-pointer walking and decoding primitives for Windows IP Helper
//! (`GetAdaptersAddresses`) FFI buffers.
//!
//! Compiled on Windows production builds and on native test builds (including
//! Linux/macOS Miri runs with `-Zmiri-strict-provenance
//! -Zmiri-symbolic-alignment-check`) so all pointer arithmetic, alignment
//! checks, linked-list traversal bounds, and UTF-16 `PWSTR` scanning are
//! verified deterministically without needing a Windows host.

use std::mem::{align_of, offset_of, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr;
use std::slice;

#[cfg(windows)]
use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, ERROR_SUCCESS};
#[cfg(windows)]
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
};
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
};

#[cfg(windows)]
use crate::AioductError;

#[cfg(windows)]
const INITIAL_ADAPTER_BUF_BYTES: u32 = 16 * 1024;
#[cfg(windows)]
const MAX_ADAPTER_BUF_BYTES: u32 = 16 * 1024 * 1024;
#[cfg(windows)]
const MAX_ADAPTER_RETRIES: usize = 5;

/// Maximum linked-list nodes traversed per Windows IP Helper list to guard
/// against corrupted or cyclic OS buffers.
pub(super) const MAX_LINKED_LIST_NODES: usize = 4096;

/// Maximum UTF-16 code units scanned from a Windows `PWSTR` pointer.
pub(super) const MAX_PWSTR_UNITS: usize = 1024;

/// WinSock `AF_INET` address family constant (`2`).
pub(super) const WINSOCK_AF_INET: u16 = 2;

/// WinSock `AF_INET6` address family constant (`23`).
pub(super) const WINSOCK_AF_INET6: u16 = 23;

/// Cross-platform mirror of WinSock `SOCKADDR_IN` (16 bytes, align 4).
///
/// Explicit `align(4)` matches WinSock's `IN_ADDR` (`S_addr: u32`) alignment so
/// `read_copy_checked_align` exercises `ptr::read_unaligned` whenever a Win32
/// buffer places `SOCKADDR_IN` behind a 2-byte-aligned `SOCKADDR` pointer.
#[repr(C, align(4))]
#[derive(Clone, Copy)]
#[cfg_attr(not(test), allow(dead_code))]
pub(super) struct RawSockAddrIn {
    pub(super) sin_family: u16,
    pub(super) sin_port: u16,
    pub(super) sin_addr: [u8; 4],
    pub(super) sin_zero: [u8; 8],
}

/// Cross-platform mirror of WinSock `SOCKADDR_IN6` (28 bytes, align 4).
#[repr(C)]
#[derive(Clone, Copy)]
#[cfg_attr(not(test), allow(dead_code))]
pub(super) struct RawSockAddrIn6 {
    pub(super) sin6_family: u16,
    pub(super) sin6_port: u16,
    pub(super) sin6_flowinfo: u32,
    pub(super) sin6_addr: [u8; 16],
    pub(super) sin6_scope_id: u32,
}

const _: () = {
    assert!(size_of::<RawSockAddrIn>() == 16);
    assert!(align_of::<RawSockAddrIn>() == 4);
    assert!(offset_of!(RawSockAddrIn, sin_family) == 0);
    assert!(offset_of!(RawSockAddrIn, sin_addr) == 4);
    assert!(size_of::<RawSockAddrIn6>() == 28);
    assert!(align_of::<RawSockAddrIn6>() == 4);
    assert!(offset_of!(RawSockAddrIn6, sin6_family) == 0);
    assert!(offset_of!(RawSockAddrIn6, sin6_addr) == 8);
};

#[cfg(windows)]
const _: () = {
    assert!(align_of::<IP_ADAPTER_ADDRESSES_LH>() <= align_of::<u64>());
    assert!(WINSOCK_AF_INET == AF_INET);
    assert!(WINSOCK_AF_INET6 == AF_INET6);
    assert!(offset_of!(SOCKADDR, sa_family) == 0);
    assert!(size_of::<RawSockAddrIn>() == size_of::<SOCKADDR_IN>());
    assert!(align_of::<RawSockAddrIn>() == align_of::<SOCKADDR_IN>());
    assert!(offset_of!(RawSockAddrIn, sin_family) == offset_of!(SOCKADDR_IN, sin_family));
    assert!(offset_of!(RawSockAddrIn, sin_addr) == offset_of!(SOCKADDR_IN, sin_addr));
    assert!(size_of::<RawSockAddrIn6>() == size_of::<SOCKADDR_IN6>());
    assert!(align_of::<RawSockAddrIn6>() == align_of::<SOCKADDR_IN6>());
    assert!(offset_of!(RawSockAddrIn6, sin6_family) == offset_of!(SOCKADDR_IN6, sin6_family));
    assert!(offset_of!(RawSockAddrIn6, sin6_addr) == offset_of!(SOCKADDR_IN6, sin6_addr));
};

/// Call Win32 `GetAdaptersAddresses(AF_UNSPEC, flags, ...)` with bounded
/// exponential buffer growth, returning an aligned `Vec<u64>` backing buffer
/// holding at least `size_of::<IP_ADAPTER_ADDRESSES_LH>()` valid bytes (or
/// `Ok(None)` when the OS reports `ERROR_NO_DATA` or an empty result).
#[cfg(windows)]
#[cfg_attr(all(not(feature = "dns"), miri), allow(dead_code))]
pub(super) fn fetch_adapter_addresses_buf(flags: u32) -> Result<Option<Vec<u64>>, AioductError> {
    let mut requested_bytes = INITIAL_ADAPTER_BUF_BYTES;
    for _ in 0..MAX_ADAPTER_RETRIES {
        if requested_bytes == 0 || requested_bytes > MAX_ADAPTER_BUF_BYTES {
            return Err(AioductError::from(std::io::Error::other(format!(
                "GetAdaptersAddresses requested invalid buffer size ({requested_bytes} bytes)"
            ))));
        }

        let word_len = (requested_bytes as usize).div_ceil(size_of::<u64>());
        let mut storage = vec![0u64; word_len];
        let allocated_bytes = word_len * size_of::<u64>();
        let mut buf_len = allocated_bytes as u32;

        // SAFETY: `storage` is a writable heap buffer of `buf_len` bytes
        // aligned to `align_of::<u64>()`, verified at compile time above to
        // satisfy `align_of::<IP_ADAPTER_ADDRESSES_LH>()`. `buf_len` points to
        // valid writable memory for the duration of the call.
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
            return Ok(None);
        }
        if status != ERROR_SUCCESS {
            return Err(AioductError::Io(crate::error::IoError::from_raw_os_error(
                status as i32,
            )));
        }
        if (buf_len as usize) < size_of::<IP_ADAPTER_ADDRESSES_LH>()
            || allocated_bytes < size_of::<IP_ADAPTER_ADDRESSES_LH>()
        {
            return Ok(None);
        }
        return Ok(Some(storage));
    }

    Err(AioductError::from(std::io::Error::other(
        "GetAdaptersAddresses buffer kept growing across retries",
    )))
}

/// Read a `Copy` C struct from `ptr`, taking an aligned `ptr::read` when
/// `ptr` satisfies `align_of::<T>()` and falling back to `ptr::read_unaligned`
/// when a Win32 buffer packs `SOCKADDR_IN`/`SOCKADDR_IN6` (align 4) behind a
/// lower-aligned `SOCKADDR` pointer (align 2).
///
/// # Safety
///
/// `ptr` must be non-null and valid for reads of `size_of::<T>()` initialized
/// bytes.
#[inline]
unsafe fn read_copy_checked_align<T: Copy>(ptr: *const T) -> T {
    if ptr.is_aligned() {
        // SAFETY: `ptr` is non-null, readable for `size_of::<T>()` bytes per
        // caller contract, and verified aligned to `align_of::<T>()`.
        unsafe { ptr::read(ptr) }
    } else {
        // SAFETY: `ptr` is non-null and readable for `size_of::<T>()` bytes per
        // caller contract; `read_unaligned` imposes no alignment requirement.
        unsafe { ptr::read_unaligned(ptr) }
    }
}

/// Extract an IPv4 or IPv6 address from a raw WinSock `SOCKET_ADDRESS`
/// `(lpSockaddr, iSockaddrLength)` pair.
///
/// Returns `None` for null pointers, negative or truncated lengths, or
/// address families other than WinSock `AF_INET` / `AF_INET6`.
///
/// # Safety
///
/// If `raw_ptr` is non-null and `sockaddr_len > 0`, `raw_ptr` must be valid
/// for reads of at least `sockaddr_len as usize` initialized bytes.
pub(super) unsafe fn parse_raw_sockaddr(raw_ptr: *const u8, sockaddr_len: i32) -> Option<IpAddr> {
    if raw_ptr.is_null() || sockaddr_len < size_of::<u16>() as i32 {
        return None;
    }

    // SAFETY: `raw_ptr` is non-null and readable for at least `size_of::<u16>()`
    // bytes per the length check above; reading only `sa_family` avoids reading
    // trailing bytes or padding of unrecognized `SOCKADDR_*` families.
    let family = unsafe { read_copy_checked_align(raw_ptr.cast::<u16>()) };

    if family == WINSOCK_AF_INET {
        if sockaddr_len < size_of::<RawSockAddrIn>() as i32 {
            return None;
        }
        // SAFETY: `sa_family == WINSOCK_AF_INET`, `sockaddr_len >= size_of::<RawSockAddrIn>()`,
        // and `RawSockAddrIn` has zero padding bytes (`2 + 2 + 4 + 8 == 16`).
        let v4 = unsafe { read_copy_checked_align(raw_ptr.cast::<RawSockAddrIn>()) };
        return Some(IpAddr::V4(Ipv4Addr::from(v4.sin_addr)));
    }

    if family == WINSOCK_AF_INET6 {
        if sockaddr_len < size_of::<RawSockAddrIn6>() as i32 {
            return None;
        }
        // SAFETY: `sa_family == WINSOCK_AF_INET6`, `sockaddr_len >= size_of::<RawSockAddrIn6>()`,
        // and `RawSockAddrIn6` has zero padding bytes (`2 + 2 + 4 + 16 + 4 == 28`).
        let v6 = unsafe { read_copy_checked_align(raw_ptr.cast::<RawSockAddrIn6>()) };
        return Some(IpAddr::V6(Ipv6Addr::from(v6.sin6_addr)));
    }

    None
}

/// Walk a nullable singly-linked C struct list up to `max_nodes` entries,
/// stopping on null, misaligned node pointers, or once `max_nodes` nodes have
/// been visited (preventing infinite loops on cyclic buffers).
///
/// # Safety
///
/// Every non-null, properly aligned pointer reachable within `max_nodes` hops
/// from `head` (following `next`) must point to an initialized `T` that stays
/// valid for shared reads and is not concurrently mutated for the duration of
/// this call.
pub(super) unsafe fn walk_linked_list<T>(
    mut current: *const T,
    max_nodes: usize,
    mut next: impl FnMut(&T) -> *const T,
    mut visit: impl FnMut(&T),
) {
    let mut visited = 0usize;
    while !current.is_null() && visited < max_nodes {
        if !current.is_aligned() {
            break;
        }
        visited += 1;
        // SAFETY: `current` is non-null, verified aligned for `T`, and the
        // caller guarantees every reachable node within `max_nodes` hops is
        // readable and immutable for the duration of this call.
        let node = unsafe { &*current };
        visit(node);
        current = next(node);
    }
}

/// Read a NUL-terminated UTF-16 `PWSTR` up to `max_units` code units.
///
/// Returns `None` for null or misaligned (`!ptr.is_aligned()`) pointers;
/// replaces unpaired UTF-16 surrogates with `U+FFFD` without panicking.
///
/// # Safety
///
/// If `ptr` is non-null and aligned for `u16`, `ptr` must be valid for reads
/// of `u16` elements up to and including the first `0` code unit or
/// `max_units` code units, whichever comes first.
pub(super) unsafe fn read_pwstr_bounded(ptr: *const u16, max_units: usize) -> Option<String> {
    if ptr.is_null() || !ptr.is_aligned() {
        return None;
    }
    let mut len = 0usize;
    while len < max_units {
        // SAFETY: `ptr` is non-null, aligned for `u16`, and readable up to
        // either the first NUL terminator or `max_units` code units per caller
        // contract.
        if unsafe { *ptr.add(len) } == 0 {
            break;
        }
        len += 1;
    }
    // SAFETY: `ptr` is non-null, aligned for `u16`, and all `len` code units
    // scanned above are initialized and within one live allocation.
    let slice = unsafe { slice::from_raw_parts(ptr, len) };
    Some(String::from_utf16_lossy(slice))
}

#[cfg(test)]
mod tests {
    use std::mem::{MaybeUninit, size_of};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::ptr;

    use super::*;

    #[repr(C, align(8))]
    struct AlignedBuf<const N: usize>([u8; N]);

    #[repr(C)]
    struct MockNode {
        id: u32,
        next: *const MockNode,
    }

    #[test]
    fn parse_raw_sockaddr_decodes_aligned_and_misaligned_ipv4_and_ipv6() {
        let v4 = RawSockAddrIn {
            sin_family: WINSOCK_AF_INET,
            sin_port: 53u16.to_be(),
            sin_addr: [192, 0, 2, 53],
            sin_zero: [0; 8],
        };
        let v6_octets = [
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x53,
        ];
        let v6 = RawSockAddrIn6 {
            sin6_family: WINSOCK_AF_INET6,
            sin6_port: 53u16.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: v6_octets,
            sin6_scope_id: 7,
        };

        // Aligned IPv4 and IPv6 reads (exact length and oversized buffer length).
        // SAFETY: `v4` and `v6` are initialized structs of their exact sizes.
        unsafe {
            assert_eq!(
                parse_raw_sockaddr(
                    ptr::addr_of!(v4).cast::<u8>(),
                    size_of::<RawSockAddrIn>() as i32
                ),
                Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)))
            );
            assert_eq!(
                parse_raw_sockaddr(
                    ptr::addr_of!(v6).cast::<u8>(),
                    size_of::<RawSockAddrIn6>() as i32
                ),
                Some(IpAddr::V6(Ipv6Addr::from(v6_octets)))
            );
        }

        // Misaligned offsets (+1 byte and +2 bytes from an 8-byte aligned base)
        // verify `read_copy_checked_align` takes the unaligned fallback without UB.
        for offset in [1usize, 2usize] {
            let mut buf4 = AlignedBuf([0u8; 32]);
            let mut buf6 = AlignedBuf([0u8; 64]);
            // SAFETY: Destination spans lie strictly within `buf4.0` / `buf6.0`
            // and do not overlap `v4` / `v6`.
            unsafe {
                ptr::copy_nonoverlapping(
                    ptr::addr_of!(v4).cast::<u8>(),
                    buf4.0.as_mut_ptr().add(offset),
                    size_of::<RawSockAddrIn>(),
                );
                ptr::copy_nonoverlapping(
                    ptr::addr_of!(v6).cast::<u8>(),
                    buf6.0.as_mut_ptr().add(offset),
                    size_of::<RawSockAddrIn6>(),
                );

                let p4 = buf4.0.as_ptr().add(offset);
                let p6 = buf6.0.as_ptr().add(offset);
                assert!(!p4.cast::<RawSockAddrIn>().is_aligned());
                assert!(!p6.cast::<RawSockAddrIn6>().is_aligned());

                assert_eq!(
                    parse_raw_sockaddr(p4, size_of::<RawSockAddrIn>() as i32),
                    Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)))
                );
                assert_eq!(
                    parse_raw_sockaddr(p6, size_of::<RawSockAddrIn6>() as i32),
                    Some(IpAddr::V6(Ipv6Addr::from(v6_octets)))
                );
            }
        }
    }

    #[test]
    fn parse_raw_sockaddr_rejects_null_truncated_negative_and_unknown_family() {
        let v4 = RawSockAddrIn {
            sin_family: WINSOCK_AF_INET,
            sin_port: 0,
            sin_addr: [1, 1, 1, 1],
            sin_zero: [0; 8],
        };
        let v6 = RawSockAddrIn6 {
            sin6_family: WINSOCK_AF_INET6,
            sin6_port: 0,
            sin6_flowinfo: 0,
            sin6_addr: [0; 16],
            sin6_scope_id: 0,
        };
        #[repr(C)]
        struct UnknownSockAddrWithUninitTail {
            sa_family: u16,
            _uninit_tail: MaybeUninit<[u8; 14]>,
        }

        let unknown = UnknownSockAddrWithUninitTail {
            sa_family: 99,
            _uninit_tail: MaybeUninit::uninit(),
        };

        // SAFETY: Null pointers and `len < 2` are rejected before dereferencing;
        // `v4`/`v6` are fully initialized and `unknown` initializes `sa_family`
        // (leaving trailing bytes uninitialized to verify under Miri that
        // unrecognized families never read bytes `2..`).
        unsafe {
            assert_eq!(parse_raw_sockaddr(ptr::null(), 28), None);
            assert_eq!(parse_raw_sockaddr(ptr::null(), 0), None);
            assert_eq!(parse_raw_sockaddr(ptr::addr_of!(v4).cast::<u8>(), -1), None);
            assert_eq!(parse_raw_sockaddr(ptr::addr_of!(v4).cast::<u8>(), 0), None);
            assert_eq!(parse_raw_sockaddr(ptr::addr_of!(v4).cast::<u8>(), 1), None);
            // Truncated AF_INET buffers (len = 2 and len = 15) must reject after reading sa_family.
            assert_eq!(parse_raw_sockaddr(ptr::addr_of!(v4).cast::<u8>(), 2), None);
            assert_eq!(
                parse_raw_sockaddr(
                    ptr::addr_of!(v4).cast::<u8>(),
                    (size_of::<RawSockAddrIn>() - 1) as i32
                ),
                None
            );
            // AF_INET6 requires 28 bytes; 2-byte, 16-byte, and 27-byte truncated buffers reject.
            assert_eq!(parse_raw_sockaddr(ptr::addr_of!(v6).cast::<u8>(), 2), None);
            assert_eq!(parse_raw_sockaddr(ptr::addr_of!(v6).cast::<u8>(), 16), None);
            assert_eq!(
                parse_raw_sockaddr(
                    ptr::addr_of!(v6).cast::<u8>(),
                    (size_of::<RawSockAddrIn6>() - 1) as i32
                ),
                None
            );
            assert_eq!(
                parse_raw_sockaddr(ptr::addr_of!(unknown).cast::<u8>(), 2),
                None
            );
            assert_eq!(
                parse_raw_sockaddr(
                    ptr::addr_of!(unknown).cast::<u8>(),
                    size_of::<UnknownSockAddrWithUninitTail>() as i32
                ),
                None
            );
        }
    }

    #[test]
    fn walk_linked_list_traverses_chain_and_stops_on_null_misaligned_cap_and_cycles() {
        // 1. Null head visits nothing.
        let mut seen = Vec::new();
        // SAFETY: Null head is never dereferenced.
        unsafe {
            walk_linked_list::<MockNode>(ptr::null(), 16, |n| n.next, |n| seen.push(n.id));
        }
        assert!(seen.is_empty());

        // 2. Acyclic 3-node chain: full traversal, cap=2 truncation, and cap=0.
        let n3 = MockNode {
            id: 30,
            next: ptr::null(),
        };
        let n2 = MockNode {
            id: 20,
            next: ptr::addr_of!(n3),
        };
        let n1 = MockNode {
            id: 10,
            next: ptr::addr_of!(n2),
        };

        let mut all = Vec::new();
        // SAFETY: `n1 -> n2 -> n3 -> null` are live stack nodes for the full call.
        unsafe {
            walk_linked_list(
                ptr::addr_of!(n1),
                MAX_LINKED_LIST_NODES,
                |n| n.next,
                |n| all.push(n.id),
            );
        }
        assert_eq!(all, vec![10, 20, 30]);

        let mut capped = Vec::new();
        // SAFETY: `n1 -> n2 -> n3` remain live for the full call.
        unsafe {
            walk_linked_list(ptr::addr_of!(n1), 2, |n| n.next, |n| capped.push(n.id));
        }
        assert_eq!(capped, vec![10, 20]);

        let mut zero = Vec::new();
        // SAFETY: `max_nodes == 0` performs zero dereferences.
        unsafe {
            walk_linked_list(ptr::addr_of!(n1), 0, |n| n.next, |n| zero.push(n.id));
        }
        assert!(zero.is_empty());

        // 3. Cyclic 2-node list terminates strictly at `max_nodes` under Miri Stacked Borrows.
        let mut cycle = [
            MockNode {
                id: 1,
                next: ptr::null(),
            },
            MockNode {
                id: 2,
                next: ptr::null(),
            },
        ];
        let base = cycle.as_mut_ptr();
        let mut cycle_ids = Vec::new();
        // SAFETY: Both pointers are derived from `base` (covering the entire
        // `[MockNode; 2]` allocation) and mutated strictly before shared reads.
        unsafe {
            (*base).next = base.add(1).cast_const();
            (*base.add(1)).next = base.cast_const();
            walk_linked_list(base.cast_const(), 5, |n| n.next, |n| cycle_ids.push(n.id));
        }
        assert_eq!(cycle_ids, vec![1, 2, 1, 2, 1]);

        // 4. Misaligned head and misaligned `next` pointer stop cleanly without dereferencing.
        let aligned_raw = AlignedBuf([0u8; 64]);
        // SAFETY: Offset +1 stays inside `aligned_raw.0` and is guaranteed misaligned for `MockNode`.
        let misaligned = unsafe { aligned_raw.0.as_ptr().add(1).cast::<MockNode>() };
        assert!(!misaligned.is_aligned());

        let mut bad_head = Vec::new();
        // SAFETY: `walk_linked_list` stops on `!is_aligned()` before dereferencing.
        unsafe {
            walk_linked_list(misaligned, 8, |n| n.next, |n| bad_head.push(n.id));
        }
        assert!(bad_head.is_empty());

        let good_then_misaligned = MockNode {
            id: 77,
            next: misaligned,
        };
        let mut partial = Vec::new();
        // SAFETY: First node is valid; second pointer is misaligned and skipped.
        unsafe {
            walk_linked_list(
                ptr::addr_of!(good_then_misaligned),
                8,
                |n| n.next,
                |n| partial.push(n.id),
            );
        }
        assert_eq!(partial, vec![77]);
    }

    #[test]
    fn read_pwstr_bounded_handles_valid_empty_null_misaligned_surrogate_and_truncated() {
        // 1. Null and misaligned pointers return None without dereferencing.
        let aligned_bytes = AlignedBuf([0u8; 16]);
        // SAFETY: Offset +1 stays inside `aligned_bytes.0` and is misaligned for `u16`.
        let misaligned_u16 = unsafe { aligned_bytes.0.as_ptr().add(1).cast::<u16>() };
        assert!(!misaligned_u16.is_aligned());

        // SAFETY: Null and misaligned pointers are rejected before reading memory.
        unsafe {
            assert_eq!(read_pwstr_bounded(ptr::null(), MAX_PWSTR_UNITS), None);
            assert_eq!(read_pwstr_bounded(misaligned_u16, MAX_PWSTR_UNITS), None);
        }

        // 2. Empty NUL-terminated string and normal string with trailing bytes after NUL.
        let empty: [u16; 1] = [0];
        let normal: Vec<u16> = "corp.example.test\0trailing".encode_utf16().collect();
        // 3. Unpaired surrogate decoded lossily.
        let surrogate: [u16; 4] = [b'a' as u16, 0xD800, b'b' as u16, 0];
        // 4. Buffer without NUL terminator bounded strictly to `max_units` (Miri checks no OOB read).
        let truncated: Vec<u16> = "abcdef".encode_utf16().collect();

        // SAFETY: Each slice pointer is aligned and readable for at least its
        // NUL-terminated prefix or `max_units`.
        unsafe {
            assert_eq!(
                read_pwstr_bounded(empty.as_ptr(), MAX_PWSTR_UNITS),
                Some(String::new())
            );
            assert_eq!(
                read_pwstr_bounded(normal.as_ptr(), MAX_PWSTR_UNITS),
                Some("corp.example.test".to_owned())
            );
            assert_eq!(
                read_pwstr_bounded(surrogate.as_ptr(), MAX_PWSTR_UNITS),
                Some("a\u{FFFD}b".to_owned())
            );
            assert_eq!(
                read_pwstr_bounded(truncated.as_ptr(), truncated.len()),
                Some("abcdef".to_owned())
            );
            assert_eq!(
                read_pwstr_bounded(truncated.as_ptr(), 3),
                Some("abc".to_owned())
            );
            assert_eq!(
                read_pwstr_bounded(truncated.as_ptr(), 0),
                Some(String::new())
            );
        }
    }
}
