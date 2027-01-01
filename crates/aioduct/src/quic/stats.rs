//! Owned, backend-independent QUIC connection statistics snapshots.
//!
//! Compiled on all native (non-`wasm32`) targets with zero third-party QUIC
//! dependency so [`Response::quic_stats`](crate::Response::quic_stats) and
//! `BlockingResponse::quic_stats` remain uniformly available regardless of
//! whether the `http3` feature is enabled.

#![forbid(unsafe_code)]

use std::time::Duration;

/// UDP datagram I/O counters for one direction (transmit or receive) of a QUIC
/// connection.
///
/// All QUIC packets are carried inside UDP datagrams, so these counters cover
/// all QUIC wire traffic on the connection up to the moment the snapshot was
/// taken.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "json", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "json", serde(default))]
pub struct QuicUdpStats {
    datagrams: u64,
    bytes: u64,
    ios: u64,
}

impl QuicUdpStats {
    /// Total number of UDP datagrams observed in this direction.
    #[must_use]
    pub const fn datagrams(&self) -> u64 {
        self.datagrams
    }

    /// Total payload bytes transferred inside UDP datagrams in this direction.
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Total number of underlying socket I/O operations executed in this
    /// direction.
    ///
    /// May be less than [`datagrams`](Self::datagrams) when GSO, GRO, or
    /// batched socket syscalls are active.
    #[must_use]
    pub const fn ios(&self) -> u64 {
        self.ios
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(crate) const fn from_quinn(stats: quinn_proto::UdpStats) -> Self {
        Self {
            datagrams: stats.datagrams,
            bytes: stats.bytes,
            ios: stats.ios,
        }
    }
}

/// Snapshot of QUIC connection and path statistics captured when HTTP/3
/// response headers were received.
///
/// Counters reflect cumulative connection-level totals (including traffic from
/// sibling streams on a multiplexed HTTP/3 connection) and instantaneous path
/// estimates (RTT, congestion window, MTU) at the moment the final HTTP/3
/// response header block was decoded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "json", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "json", serde(default))]
pub struct QuicConnectionStats {
    rtt: Duration,
    min_rtt: Duration,
    cwnd: u64,
    congestion_events: u64,
    lost_packets: u64,
    lost_bytes: u64,
    sent_packets: u64,
    sent_plpmtud_probes: u64,
    lost_plpmtud_probes: u64,
    black_holes_detected: u64,
    current_mtu: u16,
    udp_tx: QuicUdpStats,
    udp_rx: QuicUdpStats,
}

impl QuicConnectionStats {
    /// Current best estimate of the connection's round-trip time (RTT).
    #[must_use]
    pub const fn rtt(&self) -> Duration {
        self.rtt
    }

    /// Minimum RTT observed on the current path, ignoring ACK delay.
    #[must_use]
    pub const fn min_rtt(&self) -> Duration {
        self.min_rtt
    }

    /// Current congestion window in bytes.
    #[must_use]
    pub const fn cwnd(&self) -> u64 {
        self.cwnd
    }

    /// Number of congestion events recorded on the connection.
    #[must_use]
    pub const fn congestion_events(&self) -> u64 {
        self.congestion_events
    }

    /// Cumulative count of packets declared lost on the current path.
    #[must_use]
    pub const fn lost_packets(&self) -> u64 {
        self.lost_packets
    }

    /// Cumulative payload bytes declared lost on the current path.
    #[must_use]
    pub const fn lost_bytes(&self) -> u64 {
        self.lost_bytes
    }

    /// Cumulative count of QUIC packets sent on the current path.
    #[must_use]
    pub const fn sent_packets(&self) -> u64 {
        self.sent_packets
    }

    /// Cumulative count of DPLPMTUD path MTU probe packets sent.
    #[must_use]
    pub const fn sent_plpmtud_probes(&self) -> u64 {
        self.sent_plpmtud_probes
    }

    /// Cumulative count of DPLPMTUD path MTU probe packets declared lost.
    #[must_use]
    pub const fn lost_plpmtud_probes(&self) -> u64 {
        self.lost_plpmtud_probes
    }

    /// Number of path MTU black holes detected on the current path.
    #[must_use]
    pub const fn black_holes_detected(&self) -> u64 {
        self.black_holes_detected
    }

    /// Largest UDP payload size (in bytes) currently supported on the path.
    #[must_use]
    pub const fn current_mtu(&self) -> u16 {
        self.current_mtu
    }

    /// Cumulative UDP datagram transmit statistics for the connection.
    #[must_use]
    pub const fn udp_tx(&self) -> QuicUdpStats {
        self.udp_tx
    }

    /// Cumulative UDP datagram receive statistics for the connection.
    #[must_use]
    pub const fn udp_rx(&self) -> QuicUdpStats {
        self.udp_rx
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(crate) const fn from_quinn(stats: quinn_proto::ConnectionStats) -> Self {
        Self {
            rtt: stats.path.rtt,
            min_rtt: stats.path.min_rtt,
            cwnd: stats.path.cwnd,
            congestion_events: stats.path.congestion_events,
            lost_packets: stats.path.lost_packets,
            lost_bytes: stats.path.lost_bytes,
            sent_packets: stats.path.sent_packets,
            sent_plpmtud_probes: stats.path.sent_plpmtud_probes,
            lost_plpmtud_probes: stats.path.lost_plpmtud_probes,
            black_holes_detected: stats.path.black_holes_detected,
            current_mtu: stats.path.current_mtu,
            udp_tx: QuicUdpStats::from_quinn(stats.udp_tx),
            udp_rx: QuicUdpStats::from_quinn(stats.udp_rx),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_stats_are_zeroed() {
        let stats = QuicConnectionStats::default();
        assert_eq!(stats.rtt(), Duration::ZERO);
        assert_eq!(stats.min_rtt(), Duration::ZERO);
        assert_eq!(stats.cwnd(), 0);
        assert_eq!(stats.congestion_events(), 0);
        assert_eq!(stats.lost_packets(), 0);
        assert_eq!(stats.lost_bytes(), 0);
        assert_eq!(stats.sent_packets(), 0);
        assert_eq!(stats.sent_plpmtud_probes(), 0);
        assert_eq!(stats.lost_plpmtud_probes(), 0);
        assert_eq!(stats.black_holes_detected(), 0);
        assert_eq!(stats.current_mtu(), 0);
        assert_eq!(stats.udp_tx(), QuicUdpStats::default());
        assert_eq!(stats.udp_rx(), QuicUdpStats::default());
        assert_eq!(stats.udp_tx().datagrams(), 0);
        assert_eq!(stats.udp_tx().bytes(), 0);
        assert_eq!(stats.udp_tx().ios(), 0);
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    #[test]
    fn from_quinn_copies_every_path_and_udp_field() {
        let mut raw = quinn_proto::ConnectionStats::default();
        raw.path.rtt = Duration::from_millis(24);
        raw.path.min_rtt = Duration::from_millis(12);
        raw.path.cwnd = 65_536;
        raw.path.congestion_events = 2;
        raw.path.lost_packets = 3;
        raw.path.lost_bytes = 3_600;
        raw.path.sent_packets = 42;
        raw.path.sent_plpmtud_probes = 4;
        raw.path.lost_plpmtud_probes = 1;
        raw.path.black_holes_detected = 1;
        raw.path.current_mtu = 1452;
        raw.udp_tx.datagrams = 40;
        raw.udp_tx.bytes = 48_000;
        raw.udp_tx.ios = 20;
        raw.udp_rx.datagrams = 35;
        raw.udp_rx.bytes = 41_000;
        raw.udp_rx.ios = 18;

        let stats = QuicConnectionStats::from_quinn(raw);
        assert_eq!(stats.rtt(), Duration::from_millis(24));
        assert_eq!(stats.min_rtt(), Duration::from_millis(12));
        assert_eq!(stats.cwnd(), 65_536);
        assert_eq!(stats.congestion_events(), 2);
        assert_eq!(stats.lost_packets(), 3);
        assert_eq!(stats.lost_bytes(), 3_600);
        assert_eq!(stats.sent_packets(), 42);
        assert_eq!(stats.sent_plpmtud_probes(), 4);
        assert_eq!(stats.lost_plpmtud_probes(), 1);
        assert_eq!(stats.black_holes_detected(), 1);
        assert_eq!(stats.current_mtu(), 1452);
        assert_eq!(stats.udp_tx().datagrams(), 40);
        assert_eq!(stats.udp_tx().bytes(), 48_000);
        assert_eq!(stats.udp_tx().ios(), 20);
        assert_eq!(stats.udp_rx().datagrams(), 35);
        assert_eq!(stats.udp_rx().bytes(), 41_000);
        assert_eq!(stats.udp_rx().ios(), 18);

        #[cfg(feature = "json")]
        {
            let encoded = serde_json::to_string(&stats).unwrap();
            let decoded: QuicConnectionStats = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, stats);

            // Missing fields default cleanly so adding snapshot fields later
            // stays forward-compatible with persisted JSON payloads.
            let empty_decoded: QuicConnectionStats = serde_json::from_str("{}").unwrap();
            assert_eq!(empty_decoded, QuicConnectionStats::default());
        }
    }
}
