//! Address-family preference for DNS-resolved connection candidates.

use std::net::SocketAddr;

/// Controls which IP address families are used when a hostname resolves to
/// multiple addresses.
///
/// Applied to resolver results before Happy Eyeballs racing. IP-literal request
/// URLs (e.g. `http://[::1]/`) bypass this filter — an explicit literal is
/// treated as the caller's deliberate choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum AddressFamily {
    /// Use all resolved addresses (default). Happy Eyeballs interleaves
    /// IPv6 and IPv4 and races them.
    #[default]
    Any,
    /// Use only IPv4 addresses; drop IPv6. If none remain, the connection
    /// fails.
    Ipv4Only,
    /// Use only IPv6 addresses; drop IPv4. If none remain, the connection
    /// fails.
    Ipv6Only,
    /// Use all addresses but try IPv4 first, keeping IPv6 as fallback.
    PreferIpv4,
    /// Use all addresses but try IPv6 first, keeping IPv4 as fallback.
    PreferIpv6,
}

impl AddressFamily {
    /// Apply the family preference to a list of resolved addresses.
    ///
    /// `Only` variants filter out the other family; `Prefer` variants stably
    /// reorder so the preferred family comes first; `Any` is unchanged.
    /// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are treated as IPv4 for
    /// family matching and canonicalized to IPv4 under [`AddressFamily::Ipv4Only`].
    /// Order within each family is preserved.
    pub(crate) fn apply(self, addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
        //= references/rfc/rfc8305.txt#section-2
        //# Note that this document assumes that the preference policy for the
        //# host destination address favors IPv6 over IPv4.  IPv6 has many
        //# desirable properties designed to be improvements over IPv4 [RFC8200].
        //# If the host is configured to have a different preference, the
        //# recommendations in this document can be easily adapted.
        match self {
            AddressFamily::Any => addrs,
            AddressFamily::Ipv4Only => addrs
                .into_iter()
                .filter_map(|addr| {
                    let canonical = SocketAddr::new(addr.ip().to_canonical(), addr.port());
                    canonical.is_ipv4().then_some(canonical)
                })
                .collect(),
            AddressFamily::Ipv6Only => addrs
                .into_iter()
                .filter(|addr| addr.is_ipv6() && addr.ip().to_canonical().is_ipv6())
                .collect(),
            AddressFamily::PreferIpv4 => {
                let (v4, v6): (Vec<_>, Vec<_>) = addrs
                    .into_iter()
                    .partition(|addr| addr.ip().to_canonical().is_ipv4());
                v4.into_iter().chain(v6).collect()
            }
            AddressFamily::PreferIpv6 => {
                let (v6, v4): (Vec<_>, Vec<_>) = addrs
                    .into_iter()
                    .partition(|addr| addr.ip().to_canonical().is_ipv6());
                v6.into_iter().chain(v4).collect()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(n: u8) -> SocketAddr {
        format!("10.0.0.{n}:80").parse().unwrap()
    }

    fn v6(n: u8) -> SocketAddr {
        format!("[::{n}]:80").parse().unwrap()
    }

    #[test]
    fn any_is_unchanged() {
        let addrs = vec![v6(1), v4(1), v6(2)];
        assert_eq!(AddressFamily::Any.apply(addrs.clone()), addrs);
    }

    #[test]
    fn ipv4_only_drops_ipv6() {
        let out = AddressFamily::Ipv4Only.apply(vec![v6(1), v4(1), v6(2), v4(2)]);
        assert_eq!(out, vec![v4(1), v4(2)]);
    }

    #[test]
    fn ipv6_only_drops_ipv4() {
        let out = AddressFamily::Ipv6Only.apply(vec![v6(1), v4(1), v6(2), v4(2)]);
        assert_eq!(out, vec![v6(1), v6(2)]);
    }

    #[test]
    fn only_can_produce_empty() {
        assert!(AddressFamily::Ipv6Only.apply(vec![v4(1), v4(2)]).is_empty());
        assert!(AddressFamily::Ipv4Only.apply(vec![v6(1)]).is_empty());
    }

    #[test]
    fn prefer_ipv4_reorders_keeping_fallback() {
        let out = AddressFamily::PreferIpv4.apply(vec![v6(1), v4(1), v6(2), v4(2)]);
        assert_eq!(out, vec![v4(1), v4(2), v6(1), v6(2)]);
    }

    #[test]
    fn prefer_ipv6_reorders_keeping_fallback() {
        let out = AddressFamily::PreferIpv6.apply(vec![v4(1), v6(1), v4(2)]);
        assert_eq!(out, vec![v6(1), v4(1), v4(2)]);
    }

    #[test]
    fn prefer_preserves_within_family_order() {
        let out = AddressFamily::PreferIpv4.apply(vec![v4(3), v6(9), v4(1), v4(2)]);
        assert_eq!(out, vec![v4(3), v4(1), v4(2), v6(9)]);
    }

    #[test]
    fn default_is_any() {
        assert_eq!(AddressFamily::default(), AddressFamily::Any);
    }

    #[test]
    fn mapped_ipv6_follows_canonical_ipv4_family() {
        let mapped: SocketAddr = "[::ffff:192.0.2.1]:443".parse().unwrap();
        let canonical: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let native_v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();

        assert_eq!(
            AddressFamily::Ipv4Only.apply(vec![native_v6, mapped]),
            vec![canonical]
        );
        assert_eq!(
            AddressFamily::Ipv6Only.apply(vec![mapped, native_v6]),
            vec![native_v6]
        );
        assert_eq!(
            AddressFamily::PreferIpv4.apply(vec![native_v6, mapped]),
            vec![mapped, native_v6]
        );
        assert_eq!(
            AddressFamily::PreferIpv6.apply(vec![mapped, native_v6]),
            vec![native_v6, mapped]
        );
    }

    // End-to-end ordering: `apply` then the Happy Eyeballs `interleave_addrs`.
    // This guards the real connect ordering, not just the resolver output —
    // `interleave_addrs` leads with the first address's family, so a `Prefer*`
    // preference survives interleaving. Gated to non-wasm targets because the
    // `happy_eyeballs` module is native-only.
    //= references/rfc/rfc8305.txt#section-2
    //= type=test
    //# Note that this document assumes that the preference policy for the
    //# host destination address favors IPv6 over IPv4.  IPv6 has many
    //# desirable properties designed to be improvements over IPv4 [RFC8200].
    //# If the host is configured to have a different preference, the
    //# recommendations in this document can be easily adapted.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn prefer_ipv4_survives_interleave() {
        let resolved = vec![v6(1), v4(1), v6(2), v4(2)];
        let ordered = AddressFamily::PreferIpv4.apply(resolved);
        let interleaved = crate::happy_eyeballs::interleave_addrs(&ordered);
        // Assert the full attempted sequence, not just the first slot, so a
        // future interleave change can't preserve only the lead address.
        assert_eq!(interleaved, vec![v4(1), v6(1), v4(2), v6(2)]);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn prefer_ipv6_survives_interleave() {
        let resolved = vec![v4(1), v6(1), v4(2), v6(2)];
        let ordered = AddressFamily::PreferIpv6.apply(resolved);
        let interleaved = crate::happy_eyeballs::interleave_addrs(&ordered);
        assert_eq!(interleaved, vec![v6(1), v4(1), v6(2), v4(2)]);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn prefer_family_with_ipv4_mapped_ipv6_survives_interleave() {
        let mapped1: SocketAddr = "[::ffff:192.0.2.1]:443".parse().unwrap();
        let mapped2: SocketAddr = "[::ffff:192.0.2.2]:443".parse().unwrap();
        let native1: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let native2: SocketAddr = "[2001:db8::2]:443".parse().unwrap();

        let prefer_v4 = AddressFamily::PreferIpv4.apply(vec![native1, native2, mapped1, mapped2]);
        assert_eq!(
            crate::happy_eyeballs::interleave_addrs(&prefer_v4),
            vec![mapped1, native1, mapped2, native2]
        );

        let prefer_v6 = AddressFamily::PreferIpv6.apply(vec![mapped1, mapped2, native1, native2]);
        assert_eq!(
            crate::happy_eyeballs::interleave_addrs(&prefer_v6),
            vec![native1, mapped1, native2, mapped2]
        );
    }
}
