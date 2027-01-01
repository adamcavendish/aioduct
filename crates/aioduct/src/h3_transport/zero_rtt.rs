//! Isolated QUIC-only HTTP/3 0-RTT session ticket and remembered peer
//! `SETTINGS` store (RFC 9001 §4.6, RFC 9114 §7.2.4.2, RFC 9204 §3.2.3).
//!
//! Keeps QUIC TLS 1.3 resumption tickets strictly isolated from TCP TLS
//! (`h1`/`h2`) `ClientSessionStore` instances, scopes entries to the canonical
//! `(sni, target_host, target_port)` endpoint, and binds each stored session
//! ticket to the exact connection generation that supplied its remembered
//! HTTP/3 `SETTINGS` so information from different connections is never mixed
//! (RFC 9001 §4.6, RFC 9114 §7.2.4.2).

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use lru::LruCache;
use parking_lot::Mutex;
use rustls::NamedGroup;
use rustls::client::{
    ClientSessionStore, Resumption, Tls12ClientSessionValue, Tls13ClientSessionValue,
};
use rustls::pki_types::ServerName;

use crate::error::AioductError;
use crate::h3_proto::settings::PeerSettings;

/// Default maximum number of distinct HTTP/3 endpoints tracked in memory.
const DEFAULT_MAX_ENDPOINTS: usize = 256;

/// Maximum number of connection generations tracked per endpoint.
const MAX_SESSIONS_PER_ENDPOINT: usize = 4;

/// Maximum number of TLS 1.3 resumption tickets retained per connection session.
const MAX_TICKETS_PER_SESSION: usize = 4;

/// Canonical cache key scoping QUIC resumption tickets and remembered HTTP/3
/// `SETTINGS` to a single SNI and QUIC target endpoint.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct ZeroRttKey {
    sni: String,
    target_host: String,
    target_port: u16,
}

impl ZeroRttKey {
    /// Construct a normalized endpoint key from TLS SNI, target host, and port.
    pub(crate) fn new(sni: &str, target_host: &str, target_port: u16) -> Self {
        Self {
            sni: sni.trim().trim_end_matches('.').to_ascii_lowercase(),
            target_host: crate::pool::canonical_host(target_host),
            target_port,
        }
    }
}

/// Remembered HTTP/3 0-RTT state available for dialing a repeat connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ZeroRttDialInfo {
    /// Validated peer HTTP/3 `SETTINGS` observed on the originating connection.
    pub(crate) remembered_settings: PeerSettings,
    /// Originating connection generation whose 0-RTT ticket MUST be paired with
    /// [`Self::remembered_settings`] (RFC 9001 §4.6).
    pub(crate) ticket_gen: u64,
    /// Last confirmed peer socket address for single-target 0-RTT dialing.
    pub(crate) last_addr: Option<SocketAddr>,
}

/// Tickets and validated HTTP/3 `SETTINGS` belonging to a single QUIC
/// connection generation (RFC 9001 §4.6).
#[derive(Debug)]
struct ConnectionSession {
    conn_gen: u64,
    settings: Option<PeerSettings>,
    tickets: VecDeque<Tls13ClientSessionValue>,
}

impl ConnectionSession {
    fn new(conn_gen: u64) -> Self {
        Self {
            conn_gen,
            settings: None,
            tickets: VecDeque::new(),
        }
    }

    fn has_early_data_ticket(&self) -> bool {
        self.tickets
            .iter()
            .any(|ticket| ticket.max_early_data_size() == u32::MAX)
    }
}

#[derive(Debug, Default)]
struct ZeroRttEntry {
    /// Bounded per-connection sessions ordered oldest -> newest by `conn_gen`.
    sessions: VecDeque<ConnectionSession>,
    last_addr: Option<SocketAddr>,
    kx_hint: Option<NamedGroup>,
}

impl ZeroRttEntry {
    fn session_mut(&mut self, conn_gen: u64) -> &mut ConnectionSession {
        if let Some(pos) = self.sessions.iter().position(|s| s.conn_gen == conn_gen) {
            return &mut self.sessions[pos];
        }
        if self.sessions.len() >= MAX_SESSIONS_PER_ENDPOINT {
            let _ = self.sessions.pop_front();
        }
        self.sessions.push_back(ConnectionSession::new(conn_gen));
        let last = self.sessions.len() - 1;
        &mut self.sessions[last]
    }
}

/// Bounded, QUIC-only store coupling per-connection TLS 1.3 session tickets
/// with the exact remembered peer HTTP/3 `SETTINGS` from that same connection
/// (RFC 9001 §4.6, RFC 9114 §7.2.4.2).
#[derive(Debug)]
pub(crate) struct ZeroRttStore {
    next_conn_gen: AtomicU64,
    entries: Mutex<LruCache<ZeroRttKey, ZeroRttEntry>>,
}

impl Default for ZeroRttStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ZeroRttStore {
    /// Create a store bounded to [`DEFAULT_MAX_ENDPOINTS`] endpoints.
    pub(crate) fn new() -> Self {
        let cap = NonZeroUsize::new(DEFAULT_MAX_ENDPOINTS)
            .unwrap_or_else(|| unreachable!("DEFAULT_MAX_ENDPOINTS is non-zero"));
        Self::with_capacity(cap)
    }

    /// Create a store bounded to `capacity` endpoints.
    pub(crate) fn with_capacity(capacity: NonZeroUsize) -> Self {
        Self {
            next_conn_gen: AtomicU64::new(1),
            entries: Mutex::new(LruCache::new(capacity)),
        }
    }

    /// Allocate a unique monotonic generation identifier for one QUIC
    /// connection attempt.
    pub(crate) fn next_conn_gen(&self) -> u64 {
        self.next_conn_gen.fetch_add(1, Ordering::Relaxed)
    }

    /// Return remembered `PeerSettings`, its paired `ticket_gen`, and
    /// last-known-good address when this endpoint has a connection session
    /// carrying BOTH validated HTTP/3 `SETTINGS` (RFC 9114 §7.2.4.2) AND at
    /// least one QUIC 0-RTT-capable TLS 1.3 ticket (`max_early_data_size ==
    /// u32::MAX`, RFC 9001 §4.6.1) from that same connection.
    pub(crate) fn lookup_for_dial(&self, key: &ZeroRttKey) -> Option<ZeroRttDialInfo> {
        let mut entries = self.entries.lock();
        let entry = entries.get(key)?;
        for session in entry.sessions.iter().rev() {
            if let Some(remembered_settings) = session.settings
                && session.has_early_data_ticket()
            {
                return Some(ZeroRttDialInfo {
                    remembered_settings,
                    ticket_gen: session.conn_gen,
                    last_addr: entry.last_addr,
                });
            }
        }
        None
    }

    /// Record validated peer HTTP/3 `SETTINGS` and confirmed peer address for
    /// `conn_gen` after a completed 1-RTT or verified 0-RTT handshake.
    pub(crate) fn record_peer_settings(
        &self,
        key: &ZeroRttKey,
        conn_gen: u64,
        settings: PeerSettings,
        remote_addr: SocketAddr,
    ) {
        let mut entries = self.entries.lock();
        let entry = entries.get_or_insert_mut(key.clone(), ZeroRttEntry::default);
        // Drop stale sessions from earlier connections whose remembered
        // settings differ from the server's latest confirmed settings so
        // obsolete tickets are never offered for 0-RTT.
        entry.sessions.retain(|session| {
            session.conn_gen >= conn_gen || session.settings.is_some_and(|prev| prev == settings)
        });
        let session = entry.session_mut(conn_gen);
        session.settings = Some(settings);
        entry.last_addr = Some(remote_addr);
    }

    /// Discard pre-rejection sessions (`conn_gen < current_conn_gen`) when
    /// QUIC rejects 0-RTT so stale tickets from earlier connections are not
    /// retried before the current 1-RTT connection establishes fresh state.
    pub(crate) fn clear_stale_sessions_before(&self, key: &ZeroRttKey, current_conn_gen: u64) {
        let mut entries = self.entries.lock();
        if let Some(entry) = entries.peek_mut(key) {
            entry
                .sessions
                .retain(|session| session.conn_gen >= current_conn_gen);
        }
    }

    /// Forget the cached peer socket address for `key` after a failed 0-RTT dial.
    pub(crate) fn clear_last_addr(&self, key: &ZeroRttKey) {
        let mut entries = self.entries.lock();
        if let Some(entry) = entries.peek_mut(key) {
            entry.last_addr = None;
        }
    }

    /// Discard all tickets, remembered settings, and address hints for `key`
    /// (for example after an RFC 9114 §7.2.4.2 / RFC 9204 §3.2.3 violation,
    /// ALPN mismatch, QUIC `PROTOCOL_VIOLATION`, or TLS verification failure).
    pub(crate) fn invalidate(&self, key: &ZeroRttKey) {
        self.entries.lock().pop(key);
    }

    /// Create a per-connection [`ClientSessionStore`] adapter scoped strictly
    /// to `key` and tagging newly issued tickets with `conn_gen`.
    ///
    /// When `required_ticket_gen` is `Some(gen)`, [`ClientSessionStore::take_tls13_ticket`]
    /// ONLY pops an early-data-capable (`u32::MAX`) ticket belonging to `gen`,
    /// guaranteeing RFC 9001 §4.6 single-connection consistency with the
    /// remembered `PeerSettings` selected at dial time.
    pub(crate) fn session_store_for(
        self: &Arc<Self>,
        key: ZeroRttKey,
        conn_gen: u64,
        required_ticket_gen: Option<u64>,
    ) -> Arc<dyn ClientSessionStore> {
        Arc::new(EndpointSessionStore {
            store: Arc::clone(self),
            key,
            conn_gen,
            required_ticket_gen,
        })
    }
}

#[derive(Debug)]
struct EndpointSessionStore {
    store: Arc<ZeroRttStore>,
    key: ZeroRttKey,
    conn_gen: u64,
    required_ticket_gen: Option<u64>,
}

impl ClientSessionStore for EndpointSessionStore {
    fn set_kx_hint(&self, _server_name: ServerName<'static>, group: NamedGroup) {
        let mut entries = self.store.entries.lock();
        let entry = entries.get_or_insert_mut(self.key.clone(), ZeroRttEntry::default);
        entry.kx_hint = Some(group);
    }

    fn kx_hint(&self, _server_name: &ServerName<'_>) -> Option<NamedGroup> {
        self.store
            .entries
            .lock()
            .peek(&self.key)
            .and_then(|entry| entry.kx_hint)
    }

    fn set_tls12_session(
        &self,
        _server_name: ServerName<'static>,
        _value: Tls12ClientSessionValue,
    ) {
        // QUIC requires TLS 1.3 only (RFC 9001 §4.2).
    }

    fn tls12_session(&self, _server_name: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        None
    }

    fn remove_tls12_session(&self, _server_name: &ServerName<'_>) {}

    fn insert_tls13_ticket(
        &self,
        _server_name: ServerName<'static>,
        value: Tls13ClientSessionValue,
    ) {
        let mut entries = self.store.entries.lock();
        let entry = entries.get_or_insert_mut(self.key.clone(), ZeroRttEntry::default);
        let session = entry.session_mut(self.conn_gen);
        if session.tickets.len() >= MAX_TICKETS_PER_SESSION {
            let _ = session.tickets.pop_front();
        }
        session.tickets.push_back(value);
    }

    fn take_tls13_ticket(&self, _server_name: &ServerName<'_>) -> Option<Tls13ClientSessionValue> {
        let mut entries = self.store.entries.lock();
        let entry = entries.get_mut(&self.key)?;
        if let Some(required_gen) = self.required_ticket_gen {
            //= references/rfc/rfc9001.txt#section-4.6
            //# To ensure that the same information is available to both endpoints,
            //# all information used to establish 0-RTT comes from the same
            //# connection.  Endpoints cannot selectively disregard information that
            //# might alter the sending or processing of 0-RTT.
            let session = entry
                .sessions
                .iter_mut()
                .find(|s| s.conn_gen == required_gen && s.settings.is_some())?;
            let idx = session
                .tickets
                .iter()
                .position(|ticket| ticket.max_early_data_size() == u32::MAX)?;
            return session.tickets.remove(idx);
        }
        for session in entry.sessions.iter_mut().rev() {
            if let Some(ticket) = session.tickets.pop_front() {
                return Some(ticket);
            }
        }
        None
    }
}

/// Build an isolated QUIC `ClientConfig` scoped to `key` inside `store`,
/// returning both the `ClientConfig` and the unique `conn_gen` assigned to
/// this connection attempt.
///
/// Always replaces `rustls::ClientConfig::resumption` with `store`'s QUIC-only
/// endpoint adapter so TCP TLS (`h1`/`h2`) session tickets never bleed into
/// QUIC handshakes (RFC 9001 §4.6).
pub(crate) fn build_zero_rtt_client_config(
    base_tls: &rustls::ClientConfig,
    transport_config: &Arc<quinn_proto::TransportConfig>,
    store: &Arc<ZeroRttStore>,
    key: ZeroRttKey,
    required_ticket_gen: Option<u64>,
) -> Result<(quinn_proto::ClientConfig, u64), AioductError> {
    let conn_gen = store.next_conn_gen();
    let enable_early_data = required_ticket_gen.is_some();
    let mut tls = base_tls.clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.enable_early_data = enable_early_data;
    tls.resumption = Resumption::store(store.session_store_for(key, conn_gen, required_ticket_gen));

    let quic_crypto = quinn_proto::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls))
        .map_err(|e| {
            AioductError::Tls(crate::tls::TlsError::InvalidConfig {
                message: e.to_string(),
            })
        })?;
    let mut client_config = quinn_proto::ClientConfig::new(Arc::new(quic_crypto));
    client_config.transport_config(Arc::clone(transport_config));
    Ok((client_config, conn_gen))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_rtt_key_normalizes_sni_and_host() {
        let a = ZeroRttKey::new("Example.COM.", "ALT.Example.COM", 8443);
        let b = ZeroRttKey::new("example.com", "alt.example.com", 8443);
        assert_eq!(a, b);

        let v6_a = ZeroRttKey::new("example.com", "[::1]", 443);
        let v6_b = ZeroRttKey::new("example.com", "::1", 443);
        assert_eq!(v6_a, v6_b);

        let diff_port = ZeroRttKey::new("example.com", "alt.example.com", 443);
        assert_ne!(a, diff_port);
    }

    #[test]
    fn store_requires_both_ticket_and_remembered_settings_and_respects_lru_bounds() {
        let store = Arc::new(ZeroRttStore::with_capacity(NonZeroUsize::new(2).unwrap()));
        let key_a = ZeroRttKey::new("a.example", "a.example", 443);
        let key_b = ZeroRttKey::new("b.example", "b.example", 443);
        let key_c = ZeroRttKey::new("c.example", "c.example", 443);
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();

        // Settings without a ticket never enable 0-RTT.
        let settings = PeerSettings::decode(&[0x06, 0x40, 0x40]).unwrap();
        let gen_a = store.next_conn_gen();
        store.record_peer_settings(&key_a, gen_a, settings, addr);
        assert_eq!(store.lookup_for_dial(&key_a), None);

        // Clearing stale sessions and invalidating work cleanly.
        store.clear_last_addr(&key_a);
        store.clear_stale_sessions_before(&key_a, gen_a + 1);
        store.invalidate(&key_a);

        // LRU capacity bound evicts oldest key.
        let gen1 = store.next_conn_gen();
        let gen2 = store.next_conn_gen();
        let gen3 = store.next_conn_gen();
        store.record_peer_settings(&key_a, gen1, settings, addr);
        store.record_peer_settings(&key_b, gen2, settings, addr);
        store.record_peer_settings(&key_c, gen3, settings, addr);
        let entries = store.entries.lock();
        assert_eq!(entries.len(), 2);
        assert!(entries.peek(&key_a).is_none());
        assert!(entries.peek(&key_b).is_some());
        assert!(entries.peek(&key_c).is_some());
    }

    #[test]
    fn newer_connection_with_changed_settings_evicts_older_connection_session() {
        let store = Arc::new(ZeroRttStore::new());
        let key = ZeroRttKey::new("svc.example", "svc.example", 443);
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();

        let s1 = PeerSettings::decode(&[0x06, 0x40, 0x40]).unwrap();
        let s2 = PeerSettings::decode(&[0x06, 0x40, 0x80]).unwrap();
        let gen1 = store.next_conn_gen();
        let gen2 = store.next_conn_gen();

        store.record_peer_settings(&key, gen1, s1, addr);
        store.record_peer_settings(&key, gen2, s2, addr);

        let entries = store.entries.lock();
        let entry = entries.peek(&key).unwrap();
        assert_eq!(entry.sessions.len(), 1);
        assert_eq!(entry.sessions[0].conn_gen, gen2);
        assert_eq!(entry.sessions[0].settings, Some(s2));
    }
}
