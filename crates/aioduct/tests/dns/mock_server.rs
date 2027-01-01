use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{oneshot, watch};

pub(crate) const TYPE_A: u16 = 1;
pub(crate) const TYPE_CNAME: u16 = 5;
pub(crate) const TYPE_SOA: u16 = 6;
pub(crate) const TYPE_AAAA: u16 = 28;
pub(crate) const TYPE_OPT: u16 = 41;
#[cfg(feature = "dnssec")]
pub(crate) const TYPE_DS: u16 = 43;
#[cfg(feature = "dnssec")]
pub(crate) const TYPE_RRSIG: u16 = 46;
#[cfg(feature = "dnssec")]
pub(crate) const TYPE_NSEC: u16 = 47;
#[cfg(feature = "dnssec")]
pub(crate) const TYPE_DNSKEY: u16 = 48;
pub(crate) const TYPE_SVCB: u16 = 64;
pub(crate) const TYPE_HTTPS: u16 = 65;

pub(crate) const RCODE_NOERROR: u16 = 0;
pub(crate) const RCODE_FORMERR: u16 = 1;
pub(crate) const RCODE_SERVFAIL: u16 = 2;
pub(crate) const RCODE_NXDOMAIN: u16 = 3;
pub(crate) const RCODE_BADVERS: u16 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TransportKind {
    Udp,
    Tcp,
    #[cfg(feature = "dot")]
    Dot,
    #[cfg(feature = "doh")]
    Doh,
    #[cfg(feature = "doq")]
    Doq,
    #[cfg(feature = "doh3")]
    Doh3,
}

#[derive(Clone, Debug)]
pub(crate) struct ParsedQuery {
    pub(crate) txid: u16,
    pub(crate) qname_raw: String,
    pub(crate) qname_lower: String,
    pub(crate) qtype: u16,
    pub(crate) qclass: u16,
    pub(crate) has_edns0: bool,
    #[cfg(feature = "doq")]
    pub(crate) has_edns_padding: bool,
    #[cfg(feature = "doq")]
    pub(crate) has_edns_tcp_keepalive: bool,
    #[cfg(feature = "doq")]
    pub(crate) raw_wire_len: usize,
    #[cfg(feature = "dnssec")]
    pub(crate) ad: bool,
    #[cfg(feature = "dnssec")]
    pub(crate) cd: bool,
    #[cfg(feature = "dnssec")]
    pub(crate) dnssec_ok: bool,
    pub(crate) transport: TransportKind,
    pub(crate) peer: SocketAddr,
}

#[derive(Clone, Debug)]
pub(crate) enum MockRecord {
    A {
        name: String,
        ttl: u32,
        ip: Ipv4Addr,
    },
    Aaaa {
        name: String,
        ttl: u32,
        ip: Ipv6Addr,
    },
    Cname {
        name: String,
        ttl: u32,
        target: String,
    },
    Soa {
        zone: String,
        ttl: u32,
        minimum: u32,
    },
    Svcb {
        name: String,
        ttl: u32,
        rtype: u16,
        priority: u16,
        target: String,
        params_wire: Vec<u8>,
    },
    #[cfg(feature = "dnssec")]
    Raw {
        name: String,
        rtype: u16,
        ttl: u32,
        rdata: Vec<u8>,
    },
}

impl MockRecord {
    pub(crate) fn https_alias(name: &str, ttl: u32, target: &str) -> Self {
        Self::Svcb {
            name: name.to_owned(),
            ttl,
            rtype: TYPE_HTTPS,
            priority: 0,
            target: target.to_owned(),
            params_wire: Vec::new(),
        }
    }

    pub(crate) fn https_service(
        name: &str,
        ttl: u32,
        priority: u16,
        target: &str,
        params_wire: Vec<u8>,
    ) -> Self {
        Self::Svcb {
            name: name.to_owned(),
            ttl,
            rtype: TYPE_HTTPS,
            priority,
            target: target.to_owned(),
            params_wire,
        }
    }

    pub(crate) fn svcb_service(
        name: &str,
        ttl: u32,
        priority: u16,
        target: &str,
        params_wire: Vec<u8>,
    ) -> Self {
        Self::Svcb {
            name: name.to_owned(),
            ttl,
            rtype: TYPE_SVCB,
            priority,
            target: target.to_owned(),
            params_wire,
        }
    }
}

pub(crate) fn encode_svc_param_wire(key: u16, value: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&key.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
}

pub(crate) fn encode_alpn_param_value(protocols: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for proto in protocols {
        out.push(proto.len() as u8);
        out.extend_from_slice(proto);
    }
    out
}

#[derive(Clone, Debug)]
pub(crate) struct ReplyGate {
    tx: watch::Sender<bool>,
}

impl ReplyGate {
    pub(crate) fn new() -> Self {
        let (tx, _rx) = watch::channel(false);
        Self { tx }
    }

    pub(crate) fn open(&self) {
        let _ = self.tx.send_replace(true);
    }

    pub(crate) async fn wait(&self) {
        let mut rx = self.tx.subscribe();
        let _ = rx.wait_for(|open| *open).await;
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum TcpDelivery {
    #[default]
    SingleWrite,
    SplitHeaderAndChunks,
    TruncatedMidFrameEof,
    ZeroLengthFrame,
}

#[derive(Clone, Debug)]
pub(crate) struct MockReply {
    pub(crate) rcode: u16,
    pub(crate) tc: bool,
    pub(crate) ad: bool,
    pub(crate) answers: Vec<MockRecord>,
    pub(crate) authorities: Vec<MockRecord>,
    pub(crate) additionals: Vec<MockRecord>,
    pub(crate) gate: Option<ReplyGate>,
    pub(crate) drop_silently: bool,
    pub(crate) spoof_before_reply: Option<Ipv4Addr>,
    pub(crate) tcp_delivery: TcpDelivery,
    pub(crate) include_edns_tcp_keepalive: bool,
    pub(crate) edns_padding_bytes: Option<Vec<u8>>,
}

impl MockReply {
    pub(crate) fn noerror(answers: Vec<MockRecord>) -> Self {
        Self {
            rcode: RCODE_NOERROR,
            tc: false,
            ad: false,
            answers,
            authorities: Vec::new(),
            additionals: Vec::new(),
            gate: None,
            drop_silently: false,
            spoof_before_reply: None,
            tcp_delivery: TcpDelivery::SingleWrite,
            include_edns_tcp_keepalive: false,
            edns_padding_bytes: None,
        }
    }

    pub(crate) fn nodata_with_soa(zone: &str, ttl: u32) -> Self {
        Self {
            rcode: RCODE_NOERROR,
            tc: false,
            ad: false,
            answers: Vec::new(),
            authorities: vec![MockRecord::Soa {
                zone: zone.to_owned(),
                ttl,
                minimum: ttl,
            }],
            additionals: Vec::new(),
            gate: None,
            drop_silently: false,
            spoof_before_reply: None,
            tcp_delivery: TcpDelivery::SingleWrite,
            include_edns_tcp_keepalive: false,
            edns_padding_bytes: None,
        }
    }

    pub(crate) fn nxdomain_with_soa(zone: &str, ttl: u32) -> Self {
        Self {
            rcode: RCODE_NXDOMAIN,
            tc: false,
            ad: false,
            answers: Vec::new(),
            authorities: vec![MockRecord::Soa {
                zone: zone.to_owned(),
                ttl,
                minimum: ttl,
            }],
            additionals: Vec::new(),
            gate: None,
            drop_silently: false,
            spoof_before_reply: None,
            tcp_delivery: TcpDelivery::SingleWrite,
            include_edns_tcp_keepalive: false,
            edns_padding_bytes: None,
        }
    }

    pub(crate) fn nxdomain_without_soa() -> Self {
        Self {
            rcode: RCODE_NXDOMAIN,
            tc: false,
            ad: false,
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
            gate: None,
            drop_silently: false,
            spoof_before_reply: None,
            tcp_delivery: TcpDelivery::SingleWrite,
            include_edns_tcp_keepalive: false,
            edns_padding_bytes: None,
        }
    }

    pub(crate) fn error(rcode: u16) -> Self {
        Self {
            rcode,
            tc: false,
            ad: false,
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
            gate: None,
            drop_silently: false,
            spoof_before_reply: None,
            tcp_delivery: TcpDelivery::SingleWrite,
            include_edns_tcp_keepalive: false,
            edns_padding_bytes: None,
        }
    }

    pub(crate) fn truncated() -> Self {
        Self {
            rcode: RCODE_NOERROR,
            tc: true,
            ad: false,
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
            gate: None,
            drop_silently: false,
            spoof_before_reply: None,
            tcp_delivery: TcpDelivery::SingleWrite,
            include_edns_tcp_keepalive: false,
            edns_padding_bytes: None,
        }
    }

    pub(crate) fn drop_silently() -> Self {
        Self {
            rcode: RCODE_NOERROR,
            tc: false,
            ad: false,
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
            gate: None,
            drop_silently: true,
            spoof_before_reply: None,
            tcp_delivery: TcpDelivery::SingleWrite,
            include_edns_tcp_keepalive: false,
            edns_padding_bytes: None,
        }
    }

    pub(crate) fn with_additionals(mut self, additionals: Vec<MockRecord>) -> Self {
        self.additionals = additionals;
        self
    }

    #[cfg(feature = "dnssec")]
    pub(crate) fn with_authorities(mut self, authorities: Vec<MockRecord>) -> Self {
        self.authorities = authorities;
        self
    }

    #[cfg(feature = "dnssec")]
    pub(crate) fn with_ad(mut self, ad: bool) -> Self {
        self.ad = ad;
        self
    }

    pub(crate) fn with_gate(mut self, gate: ReplyGate) -> Self {
        self.gate = Some(gate);
        self
    }

    pub(crate) fn with_spoof_before_reply(mut self, poison_ip: Ipv4Addr) -> Self {
        self.spoof_before_reply = Some(poison_ip);
        self
    }

    pub(crate) fn with_tcp_split_chunks(mut self) -> Self {
        self.tcp_delivery = TcpDelivery::SplitHeaderAndChunks;
        self
    }

    pub(crate) fn with_tcp_mid_frame_eof(mut self) -> Self {
        self.tcp_delivery = TcpDelivery::TruncatedMidFrameEof;
        self
    }

    pub(crate) fn with_tcp_zero_length_frame(mut self) -> Self {
        self.tcp_delivery = TcpDelivery::ZeroLengthFrame;
        self
    }

    #[cfg(feature = "doq")]
    pub(crate) fn with_edns_tcp_keepalive(mut self) -> Self {
        self.include_edns_tcp_keepalive = true;
        self
    }

    #[cfg(feature = "doq")]
    pub(crate) fn with_edns_padding_bytes(mut self, bytes: Vec<u8>) -> Self {
        self.edns_padding_bytes = Some(bytes);
        self
    }

    pub(crate) fn encode(
        &self,
        query: &ParsedQuery,
        txid_override: Option<u16>,
        qname_override: Option<&str>,
    ) -> Vec<u8> {
        let txid = txid_override.unwrap_or(query.txid);
        let qname = qname_override.unwrap_or(&query.qname_raw);
        let low_rcode = self.rcode & 0x0F;
        let ext_rcode = (self.rcode >> 4) as u8;
        let include_opt =
            ext_rcode != 0 || self.include_edns_tcp_keepalive || self.edns_padding_bytes.is_some();

        let mut flags: u16 = 0x8000 | 0x0400 | 0x0100 | 0x0080 | low_rcode;
        if self.tc {
            flags |= 0x0200;
        }
        if self.ad {
            flags |= 0x0020;
        }

        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(&txid.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        out.extend_from_slice(&(self.answers.len() as u16).to_be_bytes());
        out.extend_from_slice(&(self.authorities.len() as u16).to_be_bytes());
        let arcount = self.additionals.len() + usize::from(include_opt);
        out.extend_from_slice(&(arcount as u16).to_be_bytes());

        // Question section (preserving exact 0x20 case)
        encode_wire_name(qname, &mut out);
        out.extend_from_slice(&query.qtype.to_be_bytes());
        out.extend_from_slice(&query.qclass.to_be_bytes());

        for rr in &self.answers {
            encode_record(rr, &mut out);
        }
        for rr in &self.authorities {
            encode_record(rr, &mut out);
        }
        for rr in &self.additionals {
            encode_record(rr, &mut out);
        }
        if include_opt {
            // Root owner name (0), TYPE=OPT(41), CLASS=1232, TTL=[ext_rcode, 0, 0, 0]
            out.push(0);
            out.extend_from_slice(&TYPE_OPT.to_be_bytes());
            out.extend_from_slice(&1232u16.to_be_bytes());
            out.extend_from_slice(&[ext_rcode, 0, 0, 0]);
            let mut opt_rdata = Vec::new();
            if self.include_edns_tcp_keepalive {
                // RFC 7828 edns-tcp-keepalive option (code=11, len=2, timeout=100)
                opt_rdata.extend_from_slice(&11u16.to_be_bytes());
                opt_rdata.extend_from_slice(&2u16.to_be_bytes());
                opt_rdata.extend_from_slice(&100u16.to_be_bytes());
            }
            if let Some(pad) = &self.edns_padding_bytes {
                // RFC 7830 EDNS(0) Padding option (code=12)
                opt_rdata.extend_from_slice(&12u16.to_be_bytes());
                opt_rdata.extend_from_slice(&(pad.len() as u16).to_be_bytes());
                opt_rdata.extend_from_slice(pad);
            }
            out.extend_from_slice(&(opt_rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(&opt_rdata);
        }
        out
    }
}

struct QueryRecorder {
    queries: Mutex<Vec<ParsedQuery>>,
}

impl QueryRecorder {
    fn new() -> Self {
        Self {
            queries: Mutex::new(Vec::new()),
        }
    }

    fn record(&self, query: ParsedQuery) {
        self.queries.lock().unwrap().push(query);
    }

    fn snapshot(&self) -> Vec<ParsedQuery> {
        self.queries.lock().unwrap().clone()
    }

    fn count(&self) -> usize {
        self.queries.lock().unwrap().len()
    }
}

/// Loopback UDP + TCP mock DNS server bound to the exact same `127.0.0.1:<port>`
/// on an isolated Tokio thread so `smol` and `compio` client tests never share
/// an executor with the test peer.
pub(crate) struct MockDnsServer {
    addr: SocketAddr,
    recorder: Arc<QueryRecorder>,
    accepted_tcp_connections: Arc<AtomicUsize>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl MockDnsServer {
    pub(crate) fn spawn(
        handler: impl Fn(&ParsedQuery) -> MockReply + Send + Sync + 'static,
    ) -> Self {
        Self::spawn_inner(false, Arc::new(handler))
    }

    pub(crate) fn spawn_close_after_one(
        handler: impl Fn(&ParsedQuery) -> MockReply + Send + Sync + 'static,
    ) -> Self {
        Self::spawn_inner(true, Arc::new(handler))
    }

    fn spawn_inner(
        close_after_one: bool,
        handler: Arc<dyn Fn(&ParsedQuery) -> MockReply + Send + Sync>,
    ) -> Self {
        let recorder = Arc::new(QueryRecorder::new());
        let server_recorder = Arc::clone(&recorder);
        let accepted_tcp_connections = Arc::new(AtomicUsize::new(0));
        let accepted_tcp_bg = Arc::clone(&accepted_tcp_connections);

        let (ready_tx, ready_rx) = mpsc::channel();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();

        let thread = thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let (tcp_listener, udp_socket, addr) = bind_shared_loopback().await;
                let udp_socket = Arc::new(udp_socket);
                ready_tx.send(addr).unwrap();

                // UDP server task
                let udp_sock_task = Arc::clone(&udp_socket);
                let udp_handler = Arc::clone(&handler);
                let udp_recorder = Arc::clone(&server_recorder);
                let udp_loop = tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        let Ok((len, peer)) = udp_sock_task.recv_from(&mut buf).await else {
                            break;
                        };
                        let Some(query) = parse_query(&buf[..len], TransportKind::Udp, peer) else {
                            continue;
                        };
                        udp_recorder.record(query.clone());
                        let reply = (udp_handler)(&query);
                        if reply.drop_silently {
                            continue;
                        }
                        let sock = Arc::clone(&udp_sock_task);
                        tokio::spawn(async move {
                            if let Some(gate) = &reply.gate {
                                gate.wait().await;
                            }
                            if let Some(poison_ip) = reply.spoof_before_reply {
                                send_spoofed_udp_sequence(&sock, &query, poison_ip).await;
                            }
                            let wire = reply.encode(&query, None, None);
                            let _ = sock.send_to(&wire, query.peer).await;
                        });
                    }
                });

                // TCP server task (RFC 1035 §4.2.2 2-byte length framing + RFC 7766 pipelining)
                let tcp_handler = Arc::clone(&handler);
                let tcp_recorder = Arc::clone(&server_recorder);
                let tcp_accepted = Arc::clone(&accepted_tcp_bg);
                let tcp_loop = tokio::spawn(async move {
                    loop {
                        let Ok((stream, peer)) = tcp_listener.accept().await else {
                            break;
                        };
                        let _ = stream.set_nodelay(true);
                        tcp_accepted.fetch_add(1, Ordering::SeqCst);
                        let handler = Arc::clone(&tcp_handler);
                        let recorder = Arc::clone(&tcp_recorder);
                        tokio::spawn(async move {
                            let (mut reader, writer) = tokio::io::split(stream);
                            let writer = Arc::new(tokio::sync::Mutex::new(Some(writer)));
                            let (abort_tx, mut abort_rx) = watch::channel(false);

                            loop {
                                let mut len_buf = [0u8; 2];
                                let read_len = tokio::select! {
                                    biased;
                                    _ = abort_rx.wait_for(|v| *v) => break,
                                    res = reader.read_exact(&mut len_buf) => res,
                                };
                                if read_len.is_err() {
                                    break;
                                }
                                let frame_len = usize::from(u16::from_be_bytes(len_buf));
                                if frame_len == 0 {
                                    break;
                                }
                                let mut body = vec![0u8; frame_len];
                                let read_body = tokio::select! {
                                    biased;
                                    _ = abort_rx.wait_for(|v| *v) => break,
                                    res = reader.read_exact(&mut body) => res,
                                };
                                if read_body.is_err() {
                                    break;
                                }
                                let Some(query) = parse_query(&body, TransportKind::Tcp, peer)
                                else {
                                    break;
                                };
                                recorder.record(query.clone());
                                let reply = (handler)(&query);
                                let writer_task = Arc::clone(&writer);
                                let abort_task = abort_tx.clone();
                                let handle = tokio::spawn(async move {
                                    if reply.drop_silently {
                                        return;
                                    }
                                    if let Some(gate) = &reply.gate {
                                        gate.wait().await;
                                    }
                                    let wire = reply.encode(&query, None, None);
                                    let prefix = (wire.len() as u16).to_be_bytes();
                                    let mut guard = writer_task.lock().await;
                                    let Some(stream) = guard.as_mut() else {
                                        return;
                                    };
                                    let close_after = match reply.tcp_delivery {
                                        TcpDelivery::SingleWrite => {
                                            let mut framed = Vec::with_capacity(2 + wire.len());
                                            framed.extend_from_slice(&prefix);
                                            framed.extend_from_slice(&wire);
                                            let _ = stream.write_all(&framed).await;
                                            let _ = stream.flush().await;
                                            close_after_one
                                        }
                                        TcpDelivery::SplitHeaderAndChunks => {
                                            let _ = stream.write_all(&prefix[..1]).await;
                                            let _ = stream.flush().await;
                                            tokio::time::sleep(Duration::from_millis(2)).await;
                                            let _ = stream.write_all(&prefix[1..]).await;
                                            let _ = stream.flush().await;
                                            for chunk in wire.chunks(7) {
                                                tokio::time::sleep(Duration::from_millis(1)).await;
                                                let _ = stream.write_all(chunk).await;
                                                let _ = stream.flush().await;
                                            }
                                            close_after_one
                                        }
                                        TcpDelivery::TruncatedMidFrameEof => {
                                            let half = (wire.len() / 2).max(1);
                                            let mut partial = Vec::with_capacity(2 + half);
                                            partial.extend_from_slice(&prefix);
                                            partial.extend_from_slice(&wire[..half]);
                                            let _ = stream.write_all(&partial).await;
                                            let _ = stream.flush().await;
                                            true
                                        }
                                        TcpDelivery::ZeroLengthFrame => {
                                            let _ = stream.write_all(&[0u8, 0u8]).await;
                                            let _ = stream.flush().await;
                                            true
                                        }
                                    };
                                    if close_after {
                                        if let Some(mut w) = guard.take() {
                                            let _ = w.shutdown().await;
                                        }
                                        let _ = abort_task.send_replace(true);
                                    }
                                });
                                if close_after_one {
                                    let _ = handle.await;
                                    break;
                                }
                            }
                            if let Some(mut w) = writer.lock().await.take() {
                                let _ = w.shutdown().await;
                            }
                        });
                    }
                });

                let _ = stop_rx.await;
                udp_loop.abort();
                tcp_loop.abort();
            });
        });

        let addr = ready_rx.recv().unwrap();
        Self {
            addr,
            recorder,
            accepted_tcp_connections,
            stop: Some(stop_tx),
            thread: Some(thread),
        }
    }

    pub(crate) fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub(crate) fn queries(&self) -> Vec<ParsedQuery> {
        self.recorder.snapshot()
    }

    pub(crate) fn query_count(&self) -> usize {
        self.recorder.count()
    }

    pub(crate) fn accepted_tcp_connections(&self) -> usize {
        self.accepted_tcp_connections.load(Ordering::SeqCst)
    }
}

impl Drop for MockDnsServer {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

async fn bind_shared_loopback() -> (TcpListener, UdpSocket, SocketAddr) {
    for _ in 0..32 {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        if let Ok(udp) = UdpSocket::bind(addr).await {
            return (tcp, udp, addr);
        }
    }
    panic!("failed to bind shared TCP+UDP loopback port for MockDnsServer");
}

async fn send_spoofed_udp_sequence(sock: &UdpSocket, query: &ParsedQuery, poison_ip: Ipv4Addr) {
    let poison_reply = MockReply::noerror(vec![MockRecord::A {
        name: query.qname_lower.clone(),
        ttl: 60,
        ip: poison_ip,
    }]);

    // 1. Wrong source port (sent from an unrelated ephemeral UDP socket).
    let rogue = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let wrong_src_wire = poison_reply.encode(query, None, None);
    let _ = rogue.send_to(&wrong_src_wire, query.peer).await;

    // 2. Burst of wrong-TXID packets from the genuine server address/port
    //    (exceeds the 16-packet cooperative yield budget to verify single-threaded
    //    executors yield cleanly without stalling or dropping the socket).
    for offset in 1u16..=24 {
        let wrong_txid_wire = poison_reply.encode(query, Some(query.txid ^ offset), None);
        let _ = sock.send_to(&wrong_txid_wire, query.peer).await;
    }

    // 3. Flipped DNS 0x20 QNAME case from the genuine server address/port.
    let flipped = flip_first_ascii_alpha(&query.qname_raw);
    let wrong_case_wire = poison_reply.encode(query, None, Some(&flipped));
    let _ = sock.send_to(&wrong_case_wire, query.peer).await;

    // 4. Truncated / malformed garbage datagram from the genuine server socket.
    let _ = sock.send_to(&[0xde, 0xad, 0xbe, 0xef], query.peer).await;

    // Give the kernel loopback queue a brief moment so spoofed datagrams land
    // before the genuine reply.
    tokio::time::sleep(Duration::from_millis(5)).await;
}

fn flip_first_ascii_alpha(raw: &str) -> String {
    let mut flipped = false;
    raw.chars()
        .map(|ch| {
            if !flipped && ch.is_ascii_alphabetic() {
                flipped = true;
                if ch.is_ascii_lowercase() {
                    ch.to_ascii_uppercase()
                } else {
                    ch.to_ascii_lowercase()
                }
            } else {
                ch
            }
        })
        .collect()
}

pub(crate) fn parse_query(
    packet: &[u8],
    transport: TransportKind,
    peer: SocketAddr,
) -> Option<ParsedQuery> {
    if packet.len() < 12 {
        return None;
    }
    let txid = u16::from_be_bytes([packet[0], packet[1]]);
    #[cfg(feature = "dnssec")]
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);
    let nscount = u16::from_be_bytes([packet[8], packet[9]]);
    let arcount = u16::from_be_bytes([packet[10], packet[11]]);
    if qdcount == 0 {
        return None;
    }

    let (qname_raw, mut offset) = decode_wire_name(packet, 12)?;
    if offset + 4 > packet.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    let qclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
    offset += 4;

    // Skip any extra questions, answers, and authorities.
    for _ in 1..qdcount {
        let (_, next) = decode_wire_name(packet, offset)?;
        offset = next + 4;
    }
    for _ in 0..(ancount + nscount) {
        offset = skip_rr(packet, offset)?;
    }

    let mut has_edns0 = false;
    #[cfg(feature = "doq")]
    let mut has_edns_padding = false;
    #[cfg(feature = "doq")]
    let mut has_edns_tcp_keepalive = false;
    #[cfg(feature = "dnssec")]
    let mut dnssec_ok = false;
    for _ in 0..arcount {
        let (_, next) = decode_wire_name(packet, offset)?;
        if next + 10 > packet.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
        let rdlen = usize::from(u16::from_be_bytes([packet[next + 8], packet[next + 9]]));
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > packet.len() {
            return None;
        }
        if rtype == TYPE_OPT {
            has_edns0 = true;
            #[cfg(feature = "dnssec")]
            {
                let edns_flags = u16::from_be_bytes([packet[next + 6], packet[next + 7]]);
                dnssec_ok = (edns_flags & 0x8000) != 0;
            }
            #[cfg(feature = "doq")]
            {
                let mut opt_pos = rdata_start;
                while opt_pos + 4 <= rdata_end {
                    let opt_code = u16::from_be_bytes([packet[opt_pos], packet[opt_pos + 1]]);
                    let opt_len = usize::from(u16::from_be_bytes([
                        packet[opt_pos + 2],
                        packet[opt_pos + 3],
                    ]));
                    let val_start = opt_pos + 4;
                    let val_end = val_start + opt_len;
                    if val_end > rdata_end {
                        break;
                    }
                    if opt_code == 11 {
                        has_edns_tcp_keepalive = true;
                    }
                    if opt_code == 12 && packet[val_start..val_end].iter().all(|&b| b == 0) {
                        has_edns_padding = true;
                    }
                    opt_pos = val_end;
                }
            }
        }
        offset = rdata_end;
    }

    let qname_lower = qname_raw.to_ascii_lowercase();
    Some(ParsedQuery {
        txid,
        qname_raw,
        qname_lower,
        qtype,
        qclass,
        has_edns0,
        #[cfg(feature = "doq")]
        has_edns_padding,
        #[cfg(feature = "doq")]
        has_edns_tcp_keepalive,
        #[cfg(feature = "doq")]
        raw_wire_len: packet.len(),
        #[cfg(feature = "dnssec")]
        ad: (flags & 0x0020) != 0,
        #[cfg(feature = "dnssec")]
        cd: (flags & 0x0010) != 0,
        #[cfg(feature = "dnssec")]
        dnssec_ok,
        transport,
        peer,
    })
}

fn skip_rr(packet: &[u8], offset: usize) -> Option<usize> {
    let (_, next) = decode_wire_name(packet, offset)?;
    if next + 10 > packet.len() {
        return None;
    }
    let rdlen = usize::from(u16::from_be_bytes([packet[next + 8], packet[next + 9]]));
    let end = next + 10 + rdlen;
    (end <= packet.len()).then_some(end)
}

fn decode_wire_name(packet: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumps = 0usize;
    let mut end_offset = None;

    loop {
        let &len = packet.get(offset)?;
        if len == 0 {
            if end_offset.is_none() {
                end_offset = Some(offset + 1);
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            let &second = packet.get(offset + 1)?;
            if end_offset.is_none() {
                end_offset = Some(offset + 2);
            }
            offset = usize::from(u16::from_be_bytes([len & 0x3F, second]));
            jumps += 1;
            if jumps > 16 {
                return None;
            }
            continue;
        }
        let label_len = usize::from(len);
        let start = offset + 1;
        let end = start + label_len;
        let slice = packet.get(start..end)?;
        labels.push(std::str::from_utf8(slice).ok()?.to_owned());
        offset = end;
    }

    let fqdn = if labels.is_empty() {
        ".".to_owned()
    } else {
        format!("{}.", labels.join("."))
    };
    Some((fqdn, end_offset?))
}

fn encode_wire_name(name: &str, out: &mut Vec<u8>) {
    let trimmed = name.trim_end_matches('.');
    if !trimmed.is_empty() {
        for label in trimmed.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
    }
    out.push(0);
}

fn encode_record(rr: &MockRecord, out: &mut Vec<u8>) {
    match rr {
        MockRecord::A { name, ttl, ip } => {
            encode_wire_name(name, out);
            out.extend_from_slice(&TYPE_A.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes()); // IN
            out.extend_from_slice(&ttl.to_be_bytes());
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&ip.octets());
        }
        MockRecord::Aaaa { name, ttl, ip } => {
            encode_wire_name(name, out);
            out.extend_from_slice(&TYPE_AAAA.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes()); // IN
            out.extend_from_slice(&ttl.to_be_bytes());
            out.extend_from_slice(&16u16.to_be_bytes());
            out.extend_from_slice(&ip.octets());
        }
        MockRecord::Cname { name, ttl, target } => {
            encode_wire_name(name, out);
            out.extend_from_slice(&TYPE_CNAME.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes()); // IN
            out.extend_from_slice(&ttl.to_be_bytes());
            let mut rdata = Vec::new();
            encode_wire_name(target, &mut rdata);
            out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(&rdata);
        }
        MockRecord::Soa { zone, ttl, minimum } => {
            encode_wire_name(zone, out);
            out.extend_from_slice(&TYPE_SOA.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes()); // IN
            out.extend_from_slice(&ttl.to_be_bytes());
            let mut rdata = Vec::new();
            encode_wire_name(&format!("ns1.{zone}"), &mut rdata);
            encode_wire_name(&format!("hostmaster.{zone}"), &mut rdata);
            rdata.extend_from_slice(&1u32.to_be_bytes()); // serial
            rdata.extend_from_slice(&60u32.to_be_bytes()); // refresh
            rdata.extend_from_slice(&60u32.to_be_bytes()); // retry
            rdata.extend_from_slice(&600u32.to_be_bytes()); // expire
            rdata.extend_from_slice(&minimum.to_be_bytes()); // minimum
            out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(&rdata);
        }
        MockRecord::Svcb {
            name,
            ttl,
            rtype,
            priority,
            target,
            params_wire,
        } => {
            encode_wire_name(name, out);
            out.extend_from_slice(&rtype.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes()); // IN
            out.extend_from_slice(&ttl.to_be_bytes());
            let mut rdata = Vec::new();
            rdata.extend_from_slice(&priority.to_be_bytes());
            encode_wire_name(target, &mut rdata);
            rdata.extend_from_slice(params_wire);
            out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(&rdata);
        }
        #[cfg(feature = "dnssec")]
        MockRecord::Raw {
            name,
            rtype,
            ttl,
            rdata,
        } => {
            encode_wire_name(name, out);
            out.extend_from_slice(&rtype.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes()); // IN
            out.extend_from_slice(&ttl.to_be_bytes());
            out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(rdata);
        }
    }
}
