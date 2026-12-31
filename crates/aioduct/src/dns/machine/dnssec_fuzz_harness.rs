//! Deterministic, zero-TLS, zero-FFI fuzz harness for end-to-end Sans-IO
//! DNSSEC validation inside [`LookupMachine`], `ValidatedExchange`, and
//! [`DnsCache`] zone-trust caching.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use crate::core::time::{MonoTime, UnixTime};
use crate::dns::cache::{
    CacheKey, CacheScope, DEFAULT_MAX_ZONE_TRUST_ENTRIES, DnsCache, DnsCacheConfig,
};
use crate::dns::config::{
    CurrentSystemConfig, DnsConfig, DnssecPolicy, DnssecTrustAnchor, DomainRoute, LookupOptions,
    LookupSource, MdnsPolicy, NameServer, NameServerProtocol, SystemConfigSnapshot,
    parse_doh_endpoint_url, parse_tls_server_name,
};
use crate::dns::dnssec::{
    InsecureReason, MockDnssecCrypto, ValidatedZoneKeys, VerifiedZoneUpdate, ZoneTrust,
};
use crate::dns::hosts::HostsTable;
use crate::dns::machine::exchange::{DnsRng, QueryTransport, QueryTransportKind};
use crate::dns::machine::lookup::{
    ExchangeId, LookupAction, LookupEvent, LookupMachine, LookupMachineConfig, LookupMode,
    LookupResult, LookupTime, RouteProbeId,
};
use crate::dns::mdns::is_dot_local;
use crate::dns::servers::ServerTracker;
use crate::dns::wire::{
    DNSKEY_FLAG_SEP, DNSKEY_FLAG_ZONE, DNSKEY_PROTOCOL_DNSSEC, DnsClass, DnskeyRecord, DsRecord,
    Header, Message, Name, NsecRecord, Rcode, Rdata, Record, RecordType, RrsigRecord, SoaRecord,
    SvcParam, SvcbRecord, WireMode, decode_message, decode_message_resilient, effective_ttl,
    encode_message, encode_rrsig_signed_data,
};
use crate::endpoint_discovery::service_binding::ServiceBindingScheme;
use crate::endpoint_discovery::types::{EndpointOutcome, EndpointSelection, EndpointView};
use crate::{AddressFamily, AioductError, DnsError};

const BASE_WALL_SECS: u32 = 1_700_000_000;
const BASE_INCEPTION: u32 = BASE_WALL_SECS - 3_600;
const BASE_EXPIRATION: u32 = BASE_WALL_SECS + 3_600;
const MAX_LOOKUP_STEPS: usize = 160;
const ALG_ED25519: u8 = 15;

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn u8(&mut self, default: u8) -> u8 {
        if let Some(&b) = self.data.get(self.pos) {
            self.pos += 1;
            b
        } else {
            default
        }
    }

    fn bool(&mut self, default: bool) -> bool {
        (self.u8(u8::from(default)) & 1) != 0
    }

    fn u16(&mut self, default: u16) -> u16 {
        let mut buf = default.to_be_bytes();
        for slot in &mut buf {
            *slot = self.u8(*slot);
        }
        u16::from_be_bytes(buf)
    }

    fn u32(&mut self, default: u32) -> u32 {
        let mut buf = default.to_be_bytes();
        for slot in &mut buf {
            *slot = self.u8(*slot);
        }
        u32::from_be_bytes(buf)
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for i in 0..len {
            out.push(self.u8((i as u8).wrapping_mul(31).wrapping_add(7)));
        }
        out
    }

    fn rest(&self) -> &'a [u8] {
        self.data.get(self.pos..).unwrap_or(&[])
    }
}

struct SeededRng {
    state: u64,
}

impl SeededRng {
    fn new(seed: u64) -> Self {
        Self {
            state: seed.wrapping_add(0x9e37_79b9_7f4a_7c15),
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut z = {
            self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            self.state
        };
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

impl DnsRng for SeededRng {
    fn next_u16(&mut self) -> Result<u16, DnsError> {
        Ok((self.next_u64() & 0xffff) as u16)
    }

    fn next_u64(&mut self) -> Result<u64, DnsError> {
        Ok(Self::next_u64(self))
    }
}

fn name(s: &str) -> Result<Name, String> {
    Name::from_ascii(s).map_err(|e| format!("invalid static name `{s}`: {e}"))
}

fn make_key(seed: u8) -> DnskeyRecord {
    DnskeyRecord {
        flags: DNSKEY_FLAG_ZONE | DNSKEY_FLAG_SEP,
        protocol: DNSKEY_PROTOCOL_DNSSEC,
        algorithm: ALG_ED25519,
        public_key: vec![seed; 32],
    }
}

fn soa_rr(owner: &Name, ttl: u32, minimum: u32) -> Result<Record, String> {
    Ok(Record::new(
        owner.clone(),
        DnsClass::In,
        ttl,
        Rdata::Soa(SoaRecord {
            mname: name("ns1.example.test.")?,
            rname: name("hostmaster.example.test.")?,
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 86_400,
            minimum,
        }),
    ))
}

fn a_rr(owner: &Name, ttl: u32, ip: Ipv4Addr) -> Record {
    Record::new(owner.clone(), DnsClass::In, ttl, Rdata::A(ip))
}

fn aaaa_rr(owner: &Name, ttl: u32, ip: Ipv6Addr) -> Record {
    Record::new(owner.clone(), DnsClass::In, ttl, Rdata::Aaaa(ip))
}

fn encode_reply(
    query: &Message,
    rcode: Rcode,
    ad: bool,
    answers: Vec<Record>,
    authorities: Vec<Record>,
    additionals: Vec<Record>,
) -> Result<Vec<u8>, String> {
    let msg = Message {
        header: Header {
            id: query.header.id,
            qr: true,
            opcode: query.header.opcode,
            aa: true,
            tc: false,
            rd: true,
            ra: true,
            z: false,
            ad,
            cd: query.header.cd,
            rcode,
            qdcount: query.questions.len() as u16,
            ancount: answers.len() as u16,
            nscount: authorities.len() as u16,
            arcount: additionals.len() as u16,
        },
        questions: query.questions.clone(),
        answers,
        authorities,
        additionals,
        edns: None,
    };
    encode_message(&msg, WireMode::Unicast).map_err(|e| format!("encode reply failed: {e}"))
}

fn is_special_no_leak(qname: &Name) -> bool {
    let fqdn = qname.to_lowercase().to_fqdn();
    fqdn == "onion."
        || fqdn.ends_with(".onion.")
        || fqdn == "localhost."
        || fqdn.ends_with(".localhost.")
}

fn udp_server(ip: [u8; 4], port: u16) -> Result<NameServer, String> {
    NameServer::udp(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port))
        .map_err(|e| format!("invalid test nameserver: {e}"))
}

fn dot_server(ip: [u8; 4], port: u16, sni: &str) -> Result<NameServer, String> {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port);
    let tls_server_name = Arc::new(
        parse_tls_server_name(sni).map_err(|e| format!("invalid test DoT SNI `{sni}`: {e}"))?,
    );
    Ok(NameServer::new(
        addr,
        NameServerProtocol::DoT { tls_server_name },
    ))
}

fn doh_server(ip: [u8; 4], port: u16, url: &str) -> Result<NameServer, String> {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port);
    let endpoint = Arc::new(
        parse_doh_endpoint_url(url).map_err(|e| format!("invalid test DoH URL `{url}`: {e}"))?,
    );
    Ok(NameServer::new(addr, NameServerProtocol::DoH { endpoint }))
}

type DnsReply = (Rcode, Vec<Record>, Vec<Record>);

struct SignedHierarchy {
    root_key: DnskeyRecord,
    test_key: DnskeyRecord,
    example_key: DnskeyRecord,
    corp_key: DnskeyRecord,
    local_route_key: DnskeyRecord,
    inception: u32,
    expiration: u32,
}

impl SignedHierarchy {
    fn new(seed: u8) -> Self {
        Self {
            root_key: make_key(seed.wrapping_add(1)),
            test_key: make_key(seed.wrapping_add(2)),
            example_key: make_key(seed.wrapping_add(3)),
            corp_key: make_key(seed.wrapping_add(4)),
            local_route_key: make_key(seed.wrapping_add(5)),
            inception: BASE_INCEPTION,
            expiration: BASE_EXPIRATION,
        }
    }

    fn root_anchor(&self) -> Result<DnssecTrustAnchor, String> {
        let digest = crate::sha256::compute(&self.root_key.ds_digest_input(&Name::root())).to_vec();
        DnssecTrustAnchor::from_ds(
            ".",
            self.root_key.key_tag(),
            self.root_key.algorithm,
            2,
            digest,
        )
        .map_err(|e| format!("root trust anchor failed: {e}"))
    }

    fn ds_for(&self, child: &Name, child_key: &DnskeyRecord, ttl: u32) -> Record {
        let digest = crate::sha256::compute(&child_key.ds_digest_input(child)).to_vec();
        Record::new(
            child.clone(),
            DnsClass::In,
            ttl,
            Rdata::Ds(DsRecord {
                key_tag: child_key.key_tag(),
                algorithm: child_key.algorithm,
                digest_type: 2,
                digest,
            }),
        )
    }

    fn sign_rrset(
        &self,
        zone: &Name,
        key: &DnskeyRecord,
        rrset: &[Record],
        expiration: u32,
    ) -> Result<Record, String> {
        self.sign_rrset_with_labels(
            zone,
            key,
            rrset,
            rrset[0].name.label_count() as u8,
            expiration,
        )
    }

    fn sign_rrset_with_labels(
        &self,
        zone: &Name,
        key: &DnskeyRecord,
        rrset: &[Record],
        labels: u8,
        expiration: u32,
    ) -> Result<Record, String> {
        let owner = &rrset[0].name;
        let ttl = rrset[0].raw_ttl;
        let mut rrsig = RrsigRecord {
            type_covered: rrset[0].rtype(),
            algorithm: key.algorithm,
            labels,
            orig_ttl: ttl,
            expiration,
            inception: self.inception,
            key_tag: key.key_tag(),
            signer_name: zone.to_lowercase(),
            signature: Vec::new(),
        };
        let refs: Vec<&Record> = rrset.iter().collect();
        let signed = encode_rrsig_signed_data(owner, DnsClass::In, &rrsig, &refs)
            .map_err(|e| format!("encode_rrsig_signed_data failed: {e}"))?;
        rrsig.signature = MockDnssecCrypto::sign(key.algorithm, &key.public_key, &signed);
        Ok(Record::new(
            owner.clone(),
            DnsClass::In,
            ttl,
            Rdata::Rrsig(rrsig),
        ))
    }

    fn sign_dnskey(&self, zone: &Name, key: &DnskeyRecord) -> Result<(Record, Record), String> {
        let rr = Record::new(zone.clone(), DnsClass::In, 300, Rdata::Dnskey(key.clone()));
        let sig = self.sign_rrset(zone, key, std::slice::from_ref(&rr), self.expiration)?;
        Ok((rr, sig))
    }

    fn sign_ds(
        &self,
        parent: &Name,
        parent_key: &DnskeyRecord,
        child: &Name,
        child_key: &DnskeyRecord,
    ) -> Result<(Record, Record), String> {
        let rr = self.ds_for(child, child_key, 300);
        let sig = self.sign_rrset(
            parent,
            parent_key,
            std::slice::from_ref(&rr),
            self.expiration,
        )?;
        Ok((rr, sig))
    }

    fn answer_insecure_ds(
        &self,
        parent: &Name,
        parent_key: &DnskeyRecord,
        child: &Name,
    ) -> Result<DnsReply, String> {
        let next = child.prepend_label(b"z").unwrap_or_else(|_| parent.clone());
        let nsec = Record::new(
            child.clone(),
            DnsClass::In,
            120,
            Rdata::Nsec(NsecRecord::from_types(
                next,
                &[RecordType::Ns, RecordType::Nsec, RecordType::Rrsig],
            )),
        );
        let nsec_sig = self.sign_rrset(
            parent,
            parent_key,
            std::slice::from_ref(&nsec),
            self.expiration,
        )?;
        let soa = soa_rr(parent, 120, 120)?;
        let soa_sig = self.sign_rrset(
            parent,
            parent_key,
            std::slice::from_ref(&soa),
            self.expiration,
        )?;
        Ok((
            Rcode::NoError,
            Vec::new(),
            vec![soa, soa_sig, nsec, nsec_sig],
        ))
    }

    fn answer_in_zone_ds(
        &self,
        zone: &Name,
        zone_key: &DnskeyRecord,
        owner: &Name,
    ) -> Result<DnsReply, String> {
        let next = zone.prepend_label(b"zzzz").unwrap_or_else(|_| zone.clone());
        let nsec = Record::new(
            owner.clone(),
            DnsClass::In,
            120,
            Rdata::Nsec(NsecRecord::from_types(
                next,
                &[
                    RecordType::A,
                    RecordType::Aaaa,
                    RecordType::Cname,
                    RecordType::Dname,
                    RecordType::Https,
                    RecordType::Nsec,
                    RecordType::Rrsig,
                ],
            )),
        );
        let nsec_sig =
            self.sign_rrset(zone, zone_key, std::slice::from_ref(&nsec), self.expiration)?;
        let soa = soa_rr(zone, 120, 120)?;
        let soa_sig =
            self.sign_rrset(zone, zone_key, std::slice::from_ref(&soa), self.expiration)?;
        Ok((
            Rcode::NoError,
            Vec::new(),
            vec![soa, soa_sig, nsec, nsec_sig],
        ))
    }

    fn answer_subquery(
        &self,
        query: &Message,
        tamper_ds: bool,
    ) -> Result<Option<DnsReply>, String> {
        let q = &query.questions[0];
        let qname_lc = q.qname.to_lowercase();
        let fqdn = qname_lc.to_fqdn();
        let root = Name::root();
        let test = name("test.")?;
        let example = name("example.test.")?;
        let corp = name("corp.example.test.")?;
        let unsigned = name("unsigned.example.test.")?;
        let local_zone = name("local.")?;
        let cluster_local = name("svc.cluster.local.")?;

        let reply = match (fqdn.as_str(), q.qtype) {
            (".", RecordType::Dnskey) => {
                let (rr, sig) = self.sign_dnskey(&root, &self.root_key)?;
                Some((Rcode::NoError, vec![rr, sig], Vec::new()))
            }
            ("test.", RecordType::Ds) => {
                let (rr, mut sig) = self.sign_ds(&root, &self.root_key, &test, &self.test_key)?;
                if tamper_ds
                    && let Rdata::Rrsig(ref mut r) = sig.rdata
                    && let Some(first) = r.signature.first_mut()
                {
                    *first ^= 0xff;
                }
                Some((Rcode::NoError, vec![rr, sig], Vec::new()))
            }
            ("test.", RecordType::Dnskey) => {
                let (rr, sig) = self.sign_dnskey(&test, &self.test_key)?;
                Some((Rcode::NoError, vec![rr, sig], Vec::new()))
            }
            ("example.test.", RecordType::Ds) => {
                let (rr, sig) = self.sign_ds(&test, &self.test_key, &example, &self.example_key)?;
                Some((Rcode::NoError, vec![rr, sig], Vec::new()))
            }
            ("example.test.", RecordType::Dnskey) => {
                let (rr, sig) = self.sign_dnskey(&example, &self.example_key)?;
                Some((Rcode::NoError, vec![rr, sig], Vec::new()))
            }
            ("corp.example.test.", RecordType::Ds) => {
                let (rr, sig) = self.sign_ds(&example, &self.example_key, &corp, &self.corp_key)?;
                Some((Rcode::NoError, vec![rr, sig], Vec::new()))
            }
            ("corp.example.test.", RecordType::Dnskey) => {
                let (rr, sig) = self.sign_dnskey(&corp, &self.corp_key)?;
                Some((Rcode::NoError, vec![rr, sig], Vec::new()))
            }
            ("unsigned.example.test.", RecordType::Ds) => {
                Some(self.answer_insecure_ds(&example, &self.example_key, &unsigned)?)
            }
            ("local.", RecordType::Ds) => {
                let (rr, sig) =
                    self.sign_ds(&root, &self.root_key, &local_zone, &self.local_route_key)?;
                Some((Rcode::NoError, vec![rr, sig], Vec::new()))
            }
            ("local.", RecordType::Dnskey) => {
                let (rr, sig) = self.sign_dnskey(&local_zone, &self.local_route_key)?;
                Some((Rcode::NoError, vec![rr, sig], Vec::new()))
            }
            ("cluster.local.", RecordType::Ds) => {
                Some(self.answer_in_zone_ds(&local_zone, &self.local_route_key, &qname_lc)?)
            }
            ("svc.cluster.local.", RecordType::Ds) => {
                let (rr, sig) = self.sign_ds(
                    &local_zone,
                    &self.local_route_key,
                    &cluster_local,
                    &self.corp_key,
                )?;
                Some((Rcode::NoError, vec![rr, sig], Vec::new()))
            }
            ("svc.cluster.local.", RecordType::Dnskey) => {
                let (rr, sig) = self.sign_dnskey(&cluster_local, &self.corp_key)?;
                Some((Rcode::NoError, vec![rr, sig], Vec::new()))
            }
            (f, RecordType::Ds) if f.ends_with(".corp.example.test.") => {
                Some(self.answer_in_zone_ds(&corp, &self.corp_key, &qname_lc)?)
            }
            (f, RecordType::Ds) if f.ends_with(".example.test.") => {
                Some(self.answer_in_zone_ds(&example, &self.example_key, &qname_lc)?)
            }
            (f, RecordType::Ds) if f.ends_with(".svc.cluster.local.") => {
                Some(self.answer_in_zone_ds(&cluster_local, &self.corp_key, &qname_lc)?)
            }
            (f, RecordType::Ds) if f.ends_with(".test.") => {
                Some(self.answer_in_zone_ds(&test, &self.test_key, &qname_lc)?)
            }
            _ => None,
        };
        Ok(reply)
    }
}

struct DrivenOutcome {
    answers: Vec<(EndpointOutcome, Option<MonoTime>)>,
    finish: LookupResult,
    non_mdns_queries: usize,
    mdns_queries: usize,
    subqueries: Vec<(SocketAddr, Name, RecordType)>,
}

enum ReplyAction {
    Udp(Vec<u8>),
    Doh { packet: Vec<u8>, age_secs: u32 },
    Mdns { packet: Vec<u8>, scope_id: u32 },
    Error(DnsError),
    Timeout,
}

fn run_lookup_loop<F>(
    machine: &mut LookupMachine,
    cache: &mut DnsCache,
    tracker: &mut ServerTracker,
    rng: &mut SeededRng,
    base_now: MonoTime,
    wall_now: UnixTime,
    mut respond: F,
) -> Result<DrivenOutcome, String>
where
    F: FnMut(&NameServer, QueryTransport, &Message, MonoTime) -> Result<ReplyAction, String>,
{
    let mut now = base_now;
    let mut in_flight: BTreeMap<ExchangeId, (NameServer, QueryTransport, Vec<u8>, MonoTime)> =
        BTreeMap::new();
    let mut in_flight_probes: BTreeSet<RouteProbeId> = BTreeSet::new();
    let mut answers = Vec::new();
    let mut finish = None;
    let mut non_mdns_queries = 0usize;
    let mut mdns_queries = 0usize;
    let mut subqueries = Vec::new();

    machine.start(cache, tracker, rng, LookupTime::same(now), wall_now);

    for _ in 0..MAX_LOOKUP_STEPS {
        while let Some(action) = machine.poll_action() {
            match action {
                LookupAction::SendQuery {
                    id,
                    server,
                    transport,
                    packet,
                    deadline,
                } => {
                    let wire_mode = if transport.kind() == QueryTransportKind::Mdns {
                        WireMode::Multicast
                    } else {
                        WireMode::Unicast
                    };
                    let decoded = decode_message(&packet, wire_mode)
                        .map_err(|e| format!("failed to decode outbound DNS query: {e}"))?;
                    let q = decoded
                        .questions
                        .first()
                        .ok_or_else(|| "outbound DNS query missing question".to_owned())?;
                    if is_special_no_leak(&q.qname) {
                        return Err(format!(
                            "DNSSEC lookup leaked outbound query for forbidden name `{}`",
                            q.qname.to_fqdn()
                        ));
                    }
                    if transport.kind() == QueryTransportKind::Mdns {
                        mdns_queries += 1;
                    } else {
                        non_mdns_queries += 1;
                        if !decoded.header.cd
                            || decoded.header.ad
                            || !decoded.edns.as_ref().is_some_and(|opt| opt.dnssec_ok)
                        {
                            return Err(format!(
                                "non-mDNS DNSSEC query violated DO=1/CD=1/AD=0 for `{}` {:?}",
                                q.qname.to_fqdn(),
                                q.qtype
                            ));
                        }
                    }
                    if matches!(q.qtype, RecordType::Ds | RecordType::Dnskey) {
                        subqueries.push((server.addr, q.qname.to_lowercase(), q.qtype));
                    }
                    in_flight.insert(id, (server, transport, packet, deadline));
                }
                LookupAction::CancelExchange { id } => {
                    in_flight.remove(&id);
                }
                LookupAction::ProbeRoutes { id, .. } => {
                    in_flight_probes.insert(id);
                }
                LookupAction::CancelRouteProbe { id } => {
                    in_flight_probes.remove(&id);
                }
                LookupAction::EmitAnswer(ans) => {
                    answers.push((ans.outcome, ans.valid_until));
                }
                LookupAction::Finish(res) => {
                    if !in_flight.is_empty() || !in_flight_probes.is_empty() {
                        return Err(format!(
                            "LookupMachine finished with leaked work (exchanges={}, probes={})",
                            in_flight.len(),
                            in_flight_probes.len()
                        ));
                    }
                    if finish.is_some() {
                        return Err("LookupMachine emitted Finish more than once".to_owned());
                    }
                    finish = Some(res);
                }
            }
        }

        if let Some(res) = finish {
            return Ok(DrivenOutcome {
                answers,
                finish: res,
                non_mdns_queries,
                mdns_queries,
                subqueries,
            });
        }

        if let Some((&probe_id, _)) = in_flight_probes.iter().next().map(|id| (id, ())) {
            in_flight_probes.remove(&probe_id);
            machine.handle_event(
                LookupEvent::RouteProbed {
                    id: probe_id,
                    sources: &[],
                    now: LookupTime::same(now),
                },
                cache,
                tracker,
                rng,
                wall_now,
            );
            continue;
        }

        if let Some((&id, (server, transport, pkt, deadline))) = in_flight.iter().next() {
            let server = server.clone();
            let transport = transport.clone();
            let pkt = pkt.clone();
            let deadline = *deadline;
            in_flight.remove(&id);
            let wire_mode = if transport.kind() == QueryTransportKind::Mdns {
                WireMode::Multicast
            } else {
                WireMode::Unicast
            };
            let decoded = decode_message(&pkt, wire_mode)
                .map_err(|e| format!("failed to re-decode query: {e}"))?;
            match respond(&server, transport.clone(), &decoded, now)? {
                ReplyAction::Udp(bytes) => {
                    machine.handle_event(
                        LookupEvent::ExchangeResponse {
                            id,
                            from: server.addr,
                            transport: transport.kind(),
                            packet: &bytes,
                            now: LookupTime::same(now),
                        },
                        cache,
                        tracker,
                        rng,
                        wall_now,
                    );
                }
                ReplyAction::Doh { packet, age_secs } => {
                    machine.handle_event(
                        LookupEvent::ExchangeDohResponse {
                            id,
                            from: server.addr,
                            packet: &packet,
                            age_secs,
                            now: LookupTime::same(now),
                        },
                        cache,
                        tracker,
                        rng,
                        wall_now,
                    );
                }
                ReplyAction::Mdns { packet, scope_id } => {
                    machine.handle_event(
                        LookupEvent::ExchangeMdnsResponse {
                            id,
                            from: server.addr,
                            scope_id,
                            packet: &packet,
                            now: LookupTime::same(now),
                        },
                        cache,
                        tracker,
                        rng,
                        wall_now,
                    );
                }
                ReplyAction::Error(error) => {
                    machine.handle_event(
                        LookupEvent::ExchangeTransportError {
                            id,
                            server: server.addr,
                            transport: transport.kind(),
                            error,
                            now: LookupTime::same(now),
                        },
                        cache,
                        tracker,
                        rng,
                        wall_now,
                    );
                }
                ReplyAction::Timeout => {
                    now = deadline.max(now);
                    machine.handle_event(
                        LookupEvent::ExchangeTimeout {
                            id,
                            now: LookupTime::same(now),
                        },
                        cache,
                        tracker,
                        rng,
                        wall_now,
                    );
                }
            }
            // If an ignored/spoofed reply kept the exchange active, expire it
            // so the loop stays strictly bounded.
            if machine.is_exchange_active(id) {
                now = deadline.max(now);
                machine.handle_event(
                    LookupEvent::ExchangeTimeout {
                        id,
                        now: LookupTime::same(now),
                    },
                    cache,
                    tracker,
                    rng,
                    wall_now,
                );
            }
            continue;
        }

        if let Some(dl) = machine.next_deadline() {
            now = dl.max(now);
            machine.handle_event(
                LookupEvent::DeadlineExpired { now },
                cache,
                tracker,
                rng,
                wall_now,
            );
            continue;
        }

        return Err("DNSSEC LookupMachine stalled with no exchanges or deadline".to_owned());
    }

    Err("DNSSEC LookupMachine exceeded step bound".to_owned())
}

/// Track 0: Fuzz `DnsCache` zone-trust LRU storage/isolation/expiry and
/// `DnssecTrustAnchor` / `DnsConfig` policy invariants.
pub fn check_zone_trust_cache_and_config(data: &[u8]) -> Result<(), String> {
    let mut c = Cursor::new(data);
    let _ = DnssecTrustAnchor::iana_root();

    let zone_choice = c.u8(0) % 5;
    let zone_str = match zone_choice {
        0 => ".",
        1 => "test.",
        2 => "example.test.",
        3 => "bad..name",
        _ => "",
    };
    let digest_type = c.u8(2) % 6;
    let digest_len = usize::from(c.u8(32) % 64);
    let digest = c.bytes(digest_len);
    let ds_res = DnssecTrustAnchor::from_ds(
        zone_str,
        c.u16(1234),
        c.u8(ALG_ED25519),
        digest_type,
        digest,
    );
    if zone_str.is_empty() || zone_str == "bad..name" {
        if ds_res.is_ok() {
            return Err("DnssecTrustAnchor::from_ds accepted invalid zone name".to_owned());
        }
    } else if digest_len == 0 && ds_res.is_ok() {
        return Err("DnssecTrustAnchor::from_ds accepted empty digest".to_owned());
    }

    let protocol = c.u8(DNSKEY_PROTOCOL_DNSSEC);
    let flags = c.u16(DNSKEY_FLAG_ZONE | DNSKEY_FLAG_SEP);
    let key_len = usize::from(c.u8(32) % 64);
    let key_bytes = c.bytes(key_len);
    let key_res = DnssecTrustAnchor::from_dnskey(zone_str, flags, protocol, ALG_ED25519, key_bytes);
    if protocol != DNSKEY_PROTOCOL_DNSSEC && key_res.is_ok() {
        return Err("DnssecTrustAnchor::from_dnskey accepted non-DNSSEC protocol".to_owned());
    }

    let policy = if c.bool(true) {
        DnssecPolicy::Validate
    } else {
        DnssecPolicy::Disabled
    };
    let s1 = udp_server([198, 51, 100, 1], 53)?;
    let cfg = DnsConfig {
        name_servers: vec![s1],
        ..Default::default()
    }
    .with_dnssec(policy);
    if cfg.dnssec_validates_scope(&CacheScope::Mdns) {
        return Err("dnssec_validates_scope must stay false for CacheScope::Mdns".to_owned());
    }
    let route_scope = CacheScope::route("corp.example.test.")
        .ok_or_else(|| "static route scope failed".to_owned())?;
    if cfg.dnssec_validates_scope(&CacheScope::Global) != (policy == DnssecPolicy::Validate)
        || cfg.dnssec_validates_scope(&route_scope) != (policy == DnssecPolicy::Validate)
    {
        return Err("dnssec_validates_scope disagreed with DnssecPolicy".to_owned());
    }

    let max_entries = usize::from(c.u8(4) % 8);
    let max_pos = Duration::from_secs(u64::from(c.u16(300) % 600));
    let max_neg = Duration::from_secs(u64::from(c.u16(60) % 300));
    let mut cache = DnsCache::new(
        DnsCacheConfig::default()
            .with_max_entries(max_entries)
            .with_max_positive_ttl(max_pos)
            .with_max_negative_ttl(max_neg),
    );
    let base_now = MonoTime::ZERO.saturating_add(Duration::from_secs(10));
    let base_wall = UnixTime::from_secs(i64::from(BASE_WALL_SECS));
    let zones = [
        Name::root(),
        name("test.")?,
        name("example.test.")?,
        name("a.example.test.")?,
        name("b.example.test.")?,
    ];

    let expected_zone_trust_cap = if max_entries == 0 {
        0
    } else {
        DEFAULT_MAX_ZONE_TRUST_ENTRIES
    };
    let op_count = usize::from(c.u8(6) % 16) + 1;
    let mut current_gen = 0u64;
    for _ in 0..op_count {
        let op = c.u8(0) % 6;
        let scope = match c.u8(0) % 3 {
            0 => CacheScope::Global,
            1 => route_scope.clone(),
            _ => CacheScope::Mdns,
        };
        let zone = zones[usize::from(c.u8(0)) % zones.len()].clone();
        match op {
            0 | 1 => {
                let ttl = effective_ttl(c.u32(120) % 900);
                let sig_rem = c.u32(180) % 900;
                let update = if c.bool(true) {
                    VerifiedZoneUpdate {
                        zone,
                        class: DnsClass::In,
                        trust: ZoneTrust::Secure(ValidatedZoneKeys {
                            keys: Arc::from([make_key(c.u8(1))]),
                            ttl,
                            sig_remaining_secs: sig_rem,
                        }),
                    }
                } else {
                    VerifiedZoneUpdate {
                        zone,
                        class: DnsClass::In,
                        trust: ZoneTrust::Insecure {
                            reason: InsecureReason::UnsignedDelegation,
                            ttl,
                        },
                    }
                };
                cache.insert_zone_trust(&scope, &[update], base_now, base_wall);
                if cache.zone_trust_len() > expected_zone_trust_cap {
                    return Err("zone trust cache exceeded capacity".to_owned());
                }
            }
            2 => {
                let advance = u64::from(c.u16(0) % 1000);
                let now = base_now.saturating_add(Duration::from_secs(advance));
                let wall = if c.bool(false) {
                    UnixTime::from_secs(i64::from(BASE_WALL_SECS).saturating_sub(10))
                } else {
                    UnixTime::from_secs(i64::from(BASE_WALL_SECS).saturating_add(advance as i64))
                };
                let _snap = cache.zone_trust_snapshot(&scope, &zone, DnsClass::In, now, wall);
                if cache.zone_trust_len() > expected_zone_trust_cap {
                    return Err("zone trust cache grew past capacity on snapshot".to_owned());
                }
            }
            3 => {
                cache.clear();
                if cache.zone_trust_len() != 0 {
                    return Err("DnsCache::clear did not clear zone trust".to_owned());
                }
            }
            4 => {
                current_gen += 1;
                cache.sync_generation(current_gen);
                if cache.zone_trust_len() != 0 {
                    return Err("DnsCache::sync_generation did not clear zone trust".to_owned());
                }
            }
            _ => {
                // Verify mDNS never retains zone trust entries.
                let before = cache.zone_trust_len();
                let update = VerifiedZoneUpdate {
                    zone,
                    class: DnsClass::In,
                    trust: ZoneTrust::Insecure {
                        reason: InsecureReason::NoTrustAnchor,
                        ttl: 60,
                    },
                };
                cache.insert_zone_trust(&CacheScope::Mdns, &[update], base_now, base_wall);
                if cache.zone_trust_len() != before {
                    return Err("CacheScope::Mdns inserted into zone trust cache".to_owned());
                }
            }
        }
    }

    Ok(())
}

/// Track 1: End-to-end signed hierarchy resolution, warm zone-trust reuse,
/// `Insecure` forged-`AD` override, `Secure` negative proofs, multi-server
/// `Bogus` failover with subquery pinning, dual-stack fail-closed, clock
/// before Unix epoch, and bypasses.
pub fn check_dnssec_resolve_and_failover(data: &[u8]) -> Result<(), String> {
    let mut c = Cursor::new(data);
    let hierarchy = SignedHierarchy::new(c.u8(1));
    let scenario = c.u8(0) % 6;
    let use_endpoints = c.bool(false);
    let af = match c.u8(0) % 3 {
        0 => AddressFamily::Ipv4Only,
        1 => AddressFamily::Ipv6Only,
        _ => AddressFamily::Any,
    };
    let upstream_ad = c.bool(false);
    let s1 = udp_server([198, 51, 100, 1], 53)?;
    let s2 = udp_server([198, 51, 100, 2], 53)?;
    let base_now = MonoTime::ZERO.saturating_add(Duration::from_secs(10));
    let wall_now = UnixTime::from_secs(i64::from(BASE_WALL_SECS));

    let make_current = |servers: Vec<NameServer>,
                        trust_neg: bool,
                        include_hosts: bool|
     -> Result<CurrentSystemConfig, String> {
        let mut options = LookupOptions {
            attempts: 1,
            timeout: Duration::from_millis(500),
            trust_ad: upstream_ad,
            rotate: false,
            ..Default::default()
        };
        if include_hosts {
            options.lookup_order = vec![LookupSource::Dns, LookupSource::Files];
        }
        let hosts = if include_hosts {
            HostsTable::parse("192.0.2.250 app.example.test\n")
        } else {
            HostsTable::default()
        };
        let mut cfg = DnsConfig {
            name_servers: servers
                .into_iter()
                .map(|s| s.with_trust_negative_responses(trust_neg))
                .collect(),
            search: vec!["example.test".to_owned()],
            options,
            hosts: hosts.clone(),
            ..Default::default()
        }
        .with_dnssec(DnssecPolicy::Validate)
        .with_dnssec_trust_anchors([hierarchy.root_anchor()?]);
        cfg.options.trust_ad = upstream_ad;
        Ok(CurrentSystemConfig {
            snapshot: Arc::new(SystemConfigSnapshot { hosts, config: cfg }),
            view: EndpointView::new(),
            generation: 1,
        })
    };

    let machine_cfg =
        LookupMachineConfig::default().with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));
    let mut cache = DnsCache::new(DnsCacheConfig::default().with_max_entries(32));
    let mut tracker = ServerTracker::new();
    let mut rng = SeededRng::new(u64::from(c.u32(42)));

    match scenario {
        0 => {
            // Positive Secure chain + RRSIG TTL clamp + warm zone-trust reuse.
            let current = make_current(vec![s1.clone()], false, false)?;
            let sig_life = u32::from(c.u8(45) % 90).max(5);
            let mode = if use_endpoints {
                LookupMode::Endpoints {
                    host: "app.example.test.".to_owned(),
                    port: 443,
                    address_family: af,
                    selection: EndpointSelection::Initial,
                }
            } else {
                LookupMode::Resolve {
                    host: "app.example.test.".to_owned(),
                    port: 443,
                    address_family: af,
                }
            };
            let mut m = LookupMachine::new(
                mode,
                Some(base_now.saturating_add(Duration::from_secs(5))),
                current.clone(),
                machine_cfg.clone(),
            );
            let out1 = run_lookup_loop(
                &mut m,
                &mut cache,
                &mut tracker,
                &mut rng,
                base_now,
                wall_now,
                |_, _, q, _| {
                    if let Some((rc, ans, auth)) = hierarchy.answer_subquery(q, false)? {
                        return Ok(ReplyAction::Udp(encode_reply(
                            q,
                            rc,
                            upstream_ad,
                            ans,
                            auth,
                            Vec::new(),
                        )?));
                    }
                    let q0 = &q.questions[0];
                    let rr = match q0.qtype {
                        RecordType::A => a_rr(&q0.qname, 300, Ipv4Addr::new(192, 0, 2, 10)),
                        _ => aaaa_rr(
                            &q0.qname,
                            300,
                            Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 10),
                        ),
                    };
                    let sig = hierarchy.sign_rrset(
                        &name("example.test.")?,
                        &hierarchy.example_key,
                        std::slice::from_ref(&rr),
                        BASE_WALL_SECS + sig_life,
                    )?;
                    Ok(ReplyAction::Udp(encode_reply(
                        q,
                        Rcode::NoError,
                        upstream_ad,
                        vec![rr, sig],
                        Vec::new(),
                        Vec::new(),
                    )?))
                },
            )?;
            match &out1.finish {
                LookupResult::Addresses(Err(e)) | LookupResult::Endpoints(Err(e)) => {
                    return Err(format!("secure positive lookup failed: {e}"));
                }
                _ => {}
            }
            if out1.subqueries.is_empty() {
                return Err("cold DNSSEC lookup emitted no DS/DNSKEY sub-queries".to_owned());
            }
            let key_a = CacheKey::global(name("app.example.test.")?, RecordType::A);
            let key_aaaa = CacheKey::global(name("app.example.test.")?, RecordType::Aaaa);
            for k in [key_a, key_aaaa] {
                if let Some(entry) = cache.peek(&k, base_now) {
                    if !entry.authenticated_data() {
                        return Err("Secure entry cached with authenticated_data=false".to_owned());
                    }
                    if entry.remaining_ttl(base_now) > Duration::from_secs(u64::from(sig_life)) {
                        return Err("Secure entry TTL exceeded RRSIG remaining lifetime".to_owned());
                    }
                }
            }
            // Second lookup (different qname in same zone) must reuse warm zone trust.
            let warm_mode = LookupMode::Resolve {
                host: "api.example.test.".to_owned(),
                port: 443,
                address_family: AddressFamily::Ipv4Only,
            };
            let mut m2 = LookupMachine::new(
                warm_mode,
                Some(base_now.saturating_add(Duration::from_secs(5))),
                current,
                machine_cfg,
            );
            let out2 = run_lookup_loop(
                &mut m2,
                &mut cache,
                &mut tracker,
                &mut rng,
                base_now,
                wall_now,
                |_, _, q, _| {
                    if let Some((rc, ans, auth)) = hierarchy.answer_subquery(q, false)? {
                        return Ok(ReplyAction::Udp(encode_reply(
                            q,
                            rc,
                            upstream_ad,
                            ans,
                            auth,
                            Vec::new(),
                        )?));
                    }
                    let q0 = &q.questions[0];
                    let rr = a_rr(&q0.qname, 300, Ipv4Addr::new(192, 0, 2, 11));
                    let sig = hierarchy.sign_rrset(
                        &name("example.test.")?,
                        &hierarchy.example_key,
                        std::slice::from_ref(&rr),
                        BASE_EXPIRATION,
                    )?;
                    Ok(ReplyAction::Udp(encode_reply(
                        q,
                        Rcode::NoError,
                        false,
                        vec![rr, sig],
                        Vec::new(),
                        Vec::new(),
                    )?))
                },
            )?;
            if let LookupResult::Addresses(Err(e)) = out2.finish {
                return Err(format!("warm DNSSEC lookup failed: {e}"));
            }
            if out2
                .subqueries
                .iter()
                .any(|(_, z, _)| z.to_fqdn() == "example.test." || z.to_fqdn() == ".")
            {
                return Err("warm zone-trust lookup re-queried cached apex DNSKEY/DS".to_owned());
            }
        }
        1 => {
            // Insecure delegation with forged upstream AD=1 must produce AD=false.
            let current = make_current(vec![s1], true, false)?;
            let mut m = LookupMachine::new(
                LookupMode::Resolve {
                    host: "web.unsigned.example.test.".to_owned(),
                    port: 443,
                    address_family: AddressFamily::Ipv4Only,
                },
                Some(base_now.saturating_add(Duration::from_secs(5))),
                current,
                machine_cfg,
            );
            let out = run_lookup_loop(
                &mut m,
                &mut cache,
                &mut tracker,
                &mut rng,
                base_now,
                wall_now,
                |_, _, q, _| {
                    if let Some((rc, ans, auth)) = hierarchy.answer_subquery(q, false)? {
                        return Ok(ReplyAction::Udp(encode_reply(
                            q,
                            rc,
                            true,
                            ans,
                            auth,
                            Vec::new(),
                        )?));
                    }
                    let q0 = &q.questions[0];
                    let rr = a_rr(&q0.qname, 120, Ipv4Addr::new(192, 0, 2, 20));
                    Ok(ReplyAction::Udp(encode_reply(
                        q,
                        Rcode::NoError,
                        true,
                        vec![rr],
                        Vec::new(),
                        Vec::new(),
                    )?))
                },
            )?;
            if let LookupResult::Addresses(Err(e)) = out.finish {
                return Err(format!("insecure delegation failed: {e}"));
            }
            let key = CacheKey::global(name("web.unsigned.example.test.")?, RecordType::A);
            if let Some(entry) = cache.peek(&key, base_now)
                && entry.authenticated_data()
            {
                return Err("Insecure delegation trusted forged upstream AD=1".to_owned());
            }
        }
        2 => {
            // Secure NXDOMAIN/NODATA trusted even with trust_negative_responses=false.
            let current = make_current(vec![s1], false, false)?;
            let is_nx = c.bool(true);
            let mut m = LookupMachine::new(
                LookupMode::Endpoints {
                    host: "missing.example.test.".to_owned(),
                    port: 443,
                    address_family: AddressFamily::Ipv4Only,
                    selection: EndpointSelection::Initial,
                },
                Some(base_now.saturating_add(Duration::from_secs(5))),
                current,
                machine_cfg,
            );
            let out = run_lookup_loop(
                &mut m,
                &mut cache,
                &mut tracker,
                &mut rng,
                base_now,
                wall_now,
                |_, _, q, _| {
                    if let Some((rc, ans, auth)) = hierarchy.answer_subquery(q, false)? {
                        return Ok(ReplyAction::Udp(encode_reply(
                            q,
                            rc,
                            false,
                            ans,
                            auth,
                            Vec::new(),
                        )?));
                    }
                    let example = name("example.test.")?;
                    let soa = soa_rr(&example, 120, 120)?;
                    let soa_sig = hierarchy.sign_rrset(
                        &example,
                        &hierarchy.example_key,
                        std::slice::from_ref(&soa),
                        BASE_EXPIRATION,
                    )?;
                    let (rc, nsec_owner, nsec_next, types) = if is_nx {
                        (
                            Rcode::NxDomain,
                            name("example.test.")?,
                            name("zzzz.example.test.")?,
                            &[
                                RecordType::Soa,
                                RecordType::Ns,
                                RecordType::Nsec,
                                RecordType::Rrsig,
                            ][..],
                        )
                    } else {
                        (
                            Rcode::NoError,
                            q.questions[0].qname.clone(),
                            name("zzzz.example.test.")?,
                            &[RecordType::Txt, RecordType::Nsec, RecordType::Rrsig][..],
                        )
                    };
                    let nsec = Record::new(
                        nsec_owner,
                        DnsClass::In,
                        120,
                        Rdata::Nsec(NsecRecord::from_types(nsec_next, types)),
                    );
                    let nsec_sig = hierarchy.sign_rrset(
                        &example,
                        &hierarchy.example_key,
                        std::slice::from_ref(&nsec),
                        BASE_EXPIRATION,
                    )?;
                    Ok(ReplyAction::Udp(encode_reply(
                        q,
                        rc,
                        false,
                        Vec::new(),
                        vec![soa, soa_sig, nsec, nsec_sig],
                        Vec::new(),
                    )?))
                },
            )?;
            let expected_ok = out.answers.iter().any(|(o, _)| {
                if is_nx {
                    matches!(o, EndpointOutcome::NxDomain)
                } else {
                    matches!(o, EndpointOutcome::NoData)
                }
            });
            if !expected_ok {
                return Err(format!(
                    "expected Secure negative outcome (is_nx={is_nx}), got {:?}",
                    out.answers
                ));
            }
        }
        3 => {
            // Multi-server Bogus failover: s1 returns bad sig / tampered DS; s2 succeeds.
            let current = make_current(vec![s1.clone(), s2], false, false)?;
            let tamper_subquery = c.bool(false);
            let mut m = LookupMachine::new(
                LookupMode::Resolve {
                    host: "app.example.test.".to_owned(),
                    port: 443,
                    address_family: AddressFamily::Ipv4Only,
                },
                Some(base_now.saturating_add(Duration::from_secs(5))),
                current,
                machine_cfg,
            );
            let out = run_lookup_loop(
                &mut m,
                &mut cache,
                &mut tracker,
                &mut rng,
                base_now,
                wall_now,
                |srv, _, q, _| {
                    let is_s1 = srv.addr == s1.addr;
                    if let Some((rc, ans, auth)) =
                        hierarchy.answer_subquery(q, is_s1 && tamper_subquery)?
                    {
                        return Ok(ReplyAction::Udp(encode_reply(
                            q,
                            rc,
                            false,
                            ans,
                            auth,
                            Vec::new(),
                        )?));
                    }
                    let q0 = &q.questions[0];
                    let rr = a_rr(&q0.qname, 120, Ipv4Addr::new(192, 0, 2, 30));
                    let mut sig = hierarchy.sign_rrset(
                        &name("example.test.")?,
                        &hierarchy.example_key,
                        std::slice::from_ref(&rr),
                        BASE_EXPIRATION,
                    )?;
                    if is_s1
                        && !tamper_subquery
                        && let Rdata::Rrsig(ref mut r) = sig.rdata
                        && let Some(first) = r.signature.first_mut()
                    {
                        *first ^= 0xaa;
                    }
                    Ok(ReplyAction::Udp(encode_reply(
                        q,
                        Rcode::NoError,
                        false,
                        vec![rr, sig],
                        Vec::new(),
                        Vec::new(),
                    )?))
                },
            )?;
            match out.finish {
                LookupResult::Addresses(Ok(addrs)) if !addrs.is_empty() => {}
                other => {
                    return Err(format!(
                        "multi-server Bogus failover did not recover via s2: {other:?}"
                    ));
                }
            }
        }
        4 => {
            // Dual-stack A Secure + AAAA Bogus fails closed without leaking /etc/hosts.
            let current = make_current(vec![s1], false, true)?;
            let mut m = LookupMachine::new(
                if use_endpoints {
                    LookupMode::Endpoints {
                        host: "app.example.test.".to_owned(),
                        port: 443,
                        address_family: AddressFamily::Any,
                        selection: EndpointSelection::Initial,
                    }
                } else {
                    LookupMode::Resolve {
                        host: "app.example.test.".to_owned(),
                        port: 443,
                        address_family: AddressFamily::Any,
                    }
                },
                Some(base_now.saturating_add(Duration::from_secs(5))),
                current,
                machine_cfg,
            );
            let out = run_lookup_loop(
                &mut m,
                &mut cache,
                &mut tracker,
                &mut rng,
                base_now,
                wall_now,
                |_, _, q, _| {
                    if let Some((rc, ans, auth)) = hierarchy.answer_subquery(q, false)? {
                        return Ok(ReplyAction::Udp(encode_reply(
                            q,
                            rc,
                            false,
                            ans,
                            auth,
                            Vec::new(),
                        )?));
                    }
                    let q0 = &q.questions[0];
                    let rr = match q0.qtype {
                        RecordType::A => a_rr(&q0.qname, 120, Ipv4Addr::new(192, 0, 2, 40)),
                        _ => aaaa_rr(
                            &q0.qname,
                            120,
                            Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 40),
                        ),
                    };
                    let mut sig = hierarchy.sign_rrset(
                        &name("example.test.")?,
                        &hierarchy.example_key,
                        std::slice::from_ref(&rr),
                        BASE_EXPIRATION,
                    )?;
                    if q0.qtype == RecordType::Aaaa
                        && let Rdata::Rrsig(ref mut r) = sig.rdata
                        && let Some(first) = r.signature.first_mut()
                    {
                        *first ^= 0x55;
                    }
                    Ok(ReplyAction::Udp(encode_reply(
                        q,
                        Rcode::NoError,
                        false,
                        vec![rr, sig],
                        Vec::new(),
                        Vec::new(),
                    )?))
                },
            )?;
            let is_bogus = matches!(
                &out.finish,
                LookupResult::Addresses(Err(AioductError::Dns(DnsError::DnssecValidation(_))))
                    | LookupResult::Endpoints(Err(AioductError::Dns(DnsError::DnssecValidation(
                        _
                    ))))
            );
            if !is_bogus {
                return Err(format!(
                    "dual-stack AAAA Bogus did not fail closed with DnssecValidation: {:?}",
                    out.finish
                ));
            }
        }
        _ => {
            // Verify UnixTime::from_secs(0) and bypasses (.localhost., .onion., IP literal) emit zero leaked queries.
            let current = make_current(vec![s1, s2], false, false)?;
            let mut m = LookupMachine::new(
                LookupMode::Resolve {
                    host: "app.example.test.".to_owned(),
                    port: 443,
                    address_family: AddressFamily::Ipv4Only,
                },
                Some(base_now.saturating_add(Duration::from_secs(5))),
                current.clone(),
                machine_cfg.clone(),
            );
            let _out = run_lookup_loop(
                &mut m,
                &mut cache,
                &mut tracker,
                &mut rng,
                base_now,
                UnixTime::from_secs(0),
                |_, _, q, _| {
                    if let Some((rc, ans, auth)) = hierarchy.answer_subquery(q, false)? {
                        return Ok(ReplyAction::Udp(encode_reply(
                            q,
                            rc,
                            false,
                            ans,
                            auth,
                            Vec::new(),
                        )?));
                    }
                    let q0 = &q.questions[0];
                    let rr = a_rr(&q0.qname, 120, Ipv4Addr::new(192, 0, 2, 50));
                    let sig = hierarchy.sign_rrset(
                        &name("example.test.")?,
                        &hierarchy.example_key,
                        std::slice::from_ref(&rr),
                        BASE_EXPIRATION,
                    )?;
                    Ok(ReplyAction::Udp(encode_reply(
                        q,
                        Rcode::NoError,
                        false,
                        vec![rr, sig],
                        Vec::new(),
                        Vec::new(),
                    )?))
                },
            )?;
            // Verify bypasses (.localhost., .onion., IP literal) emit zero queries.
            for host in ["localhost.", "hidden.onion.", "192.0.2.99"] {
                let mut bm = LookupMachine::new(
                    LookupMode::Resolve {
                        host: host.to_owned(),
                        port: 443,
                        address_family: AddressFamily::Ipv4Only,
                    },
                    Some(base_now.saturating_add(Duration::from_secs(5))),
                    current.clone(),
                    machine_cfg.clone(),
                );
                let bout = run_lookup_loop(
                    &mut bm,
                    &mut cache,
                    &mut tracker,
                    &mut rng,
                    base_now,
                    wall_now,
                    |_, _, _, _| Err("bypassed lookup emitted unexpected wire query".to_owned()),
                )?;
                if bout.non_mdns_queries != 0 || bout.mdns_queries != 0 {
                    return Err(format!("bypassed host `{host}` leaked wire query"));
                }
            }
        }
    }

    Ok(())
}

/// Track 2: Boundary-prefix trimming, `CNAME`/`DNAME` referrals, `.onion.`,
/// `.localhost.`, mDNS `.local.`, split-DNS `DomainRoute`, and signed `CNAME`
/// into an `Insecure` zone.
pub fn check_dnssec_boundary_prefix_and_referrals(data: &[u8]) -> Result<(), String> {
    let mut c = Cursor::new(data);
    let hierarchy = SignedHierarchy::new(c.u8(7));
    let scenario = c.u8(0) % 5;
    let s1 = udp_server([198, 51, 100, 1], 53)?;
    let corp_srv = udp_server([10, 0, 0, 53], 53)?;
    let base_now = MonoTime::ZERO.saturating_add(Duration::from_secs(10));
    let wall_now = UnixTime::from_secs(i64::from(BASE_WALL_SECS));

    let mut cfg = DnsConfig {
        name_servers: vec![s1],
        domain_routes: vec![
            DomainRoute::new("corp.example.test.", vec![corp_srv.clone()])
                .map_err(|e| format!("corp route failed: {e}"))?,
            DomainRoute::new("svc.cluster.local.", vec![corp_srv.clone()])
                .map_err(|e| format!("cluster.local route failed: {e}"))?,
        ],
        mdns_policy: MdnsPolicy::Rfc6762,
        options: LookupOptions {
            attempts: 1,
            timeout: Duration::from_millis(500),
            ..Default::default()
        },
        ..Default::default()
    }
    .with_dnssec(DnssecPolicy::Validate)
    .with_dnssec_trust_anchors([hierarchy.root_anchor()?]);
    cfg.options.trust_ad = c.bool(false);

    let current = CurrentSystemConfig {
        snapshot: Arc::new(SystemConfigSnapshot {
            hosts: HostsTable::default(),
            config: cfg,
        }),
        view: EndpointView::new(),
        generation: 1,
    };
    let machine_cfg =
        LookupMachineConfig::default().with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));
    let mut cache = DnsCache::new(DnsCacheConfig::default().with_max_entries(32));
    let mut tracker = ServerTracker::new();
    let mut rng = SeededRng::new(u64::from(c.u32(99)));
    let example = name("example.test.")?;

    match scenario {
        0 | 1 => {
            // Signed CNAME crossing into .onion. (reject, zero leak) or .localhost. (loopback, zero leak).
            let target = if scenario == 0 {
                name("secret.onion.")?
            } else {
                name("loop.localhost.")?
            };
            let mut m = LookupMachine::new(
                LookupMode::Resolve {
                    host: "alias.example.test.".to_owned(),
                    port: 443,
                    address_family: AddressFamily::Ipv4Only,
                },
                Some(base_now.saturating_add(Duration::from_secs(5))),
                current,
                machine_cfg,
            );
            let out = run_lookup_loop(
                &mut m,
                &mut cache,
                &mut tracker,
                &mut rng,
                base_now,
                wall_now,
                |_, _, q, _| {
                    if let Some((rc, ans, auth)) = hierarchy.answer_subquery(q, false)? {
                        return Ok(ReplyAction::Udp(encode_reply(
                            q,
                            rc,
                            false,
                            ans,
                            auth,
                            Vec::new(),
                        )?));
                    }
                    let q0 = &q.questions[0];
                    let cname = Record::new(
                        q0.qname.clone(),
                        DnsClass::In,
                        120,
                        Rdata::Cname(target.clone()),
                    );
                    let cname_sig = hierarchy.sign_rrset(
                        &example,
                        &hierarchy.example_key,
                        std::slice::from_ref(&cname),
                        BASE_EXPIRATION,
                    )?;
                    // Attach bogus out-of-scope authority SOA/NSEC to verify BoundaryPrefix strips it.
                    let bad_auth = soa_rr(&target, 60, 60)?;
                    Ok(ReplyAction::Udp(encode_reply(
                        q,
                        Rcode::NoError,
                        false,
                        vec![cname, cname_sig],
                        vec![bad_auth],
                        Vec::new(),
                    )?))
                },
            )?;
            if scenario == 0 {
                if let LookupResult::Addresses(Ok(_)) = out.finish {
                    return Err("CNAME to .onion. succeeded instead of failing closed".to_owned());
                }
            } else if let LookupResult::Addresses(Err(e)) = out.finish {
                return Err(format!("CNAME to .localhost. failed: {e}"));
            }
        }
        2 => {
            // Signed CNAME crossing into split-DNS DomainRoute (`corp.example.test.`).
            let corp = name("corp.example.test.")?;
            let corp_target = name("int.corp.example.test.")?;
            let mut m = LookupMachine::new(
                LookupMode::Resolve {
                    host: "portal.example.test.".to_owned(),
                    port: 443,
                    address_family: AddressFamily::Ipv4Only,
                },
                Some(base_now.saturating_add(Duration::from_secs(5))),
                current,
                machine_cfg,
            );
            let include_parent_nsec = c.bool(true);
            let out = run_lookup_loop(
                &mut m,
                &mut cache,
                &mut tracker,
                &mut rng,
                base_now,
                wall_now,
                |_, _, q, _| {
                    if let Some((rc, ans, auth)) = hierarchy.answer_subquery(q, false)? {
                        return Ok(ReplyAction::Udp(encode_reply(
                            q,
                            rc,
                            false,
                            ans,
                            auth,
                            Vec::new(),
                        )?));
                    }
                    let q0 = &q.questions[0];
                    let q_lc = q0.qname.to_lowercase();
                    if q_lc == name("portal.example.test.")? {
                        let cname = Record::new(
                            q0.qname.clone(),
                            DnsClass::In,
                            120,
                            Rdata::Cname(corp_target.clone()),
                        );
                        let sig = hierarchy.sign_rrset(
                            &example,
                            &hierarchy.example_key,
                            std::slice::from_ref(&cname),
                            BASE_EXPIRATION,
                        )?;
                        let mut auth = Vec::new();
                        if include_parent_nsec {
                            let deleg = Record::new(
                                corp.clone(),
                                DnsClass::In,
                                120,
                                Rdata::Nsec(NsecRecord::from_types(
                                    name("zzz.example.test.")?,
                                    &[
                                        RecordType::Ns,
                                        RecordType::Ds,
                                        RecordType::Nsec,
                                        RecordType::Rrsig,
                                    ],
                                )),
                            );
                            let dsig = hierarchy.sign_rrset(
                                &example,
                                &hierarchy.example_key,
                                std::slice::from_ref(&deleg),
                                BASE_EXPIRATION,
                            )?;
                            auth.extend([deleg, dsig]);
                        }
                        Ok(ReplyAction::Udp(encode_reply(
                            q,
                            Rcode::NoError,
                            false,
                            vec![cname, sig],
                            auth,
                            Vec::new(),
                        )?))
                    } else {
                        let rr = a_rr(&q0.qname, 120, Ipv4Addr::new(10, 0, 0, 77));
                        let sig = hierarchy.sign_rrset(
                            &corp,
                            &hierarchy.corp_key,
                            std::slice::from_ref(&rr),
                            BASE_EXPIRATION,
                        )?;
                        Ok(ReplyAction::Udp(encode_reply(
                            q,
                            Rcode::NoError,
                            false,
                            vec![rr, sig],
                            Vec::new(),
                            Vec::new(),
                        )?))
                    }
                },
            )?;
            if let LookupResult::Addresses(Err(e)) = out.finish {
                return Err(format!("split-DNS CNAME referral failed: {e}"));
            }
        }
        3 => {
            // RFC 6672 DNAME-only or DNAME+synthesized CNAME (plus YXDOMAIN case).
            let include_synth = c.bool(true);
            let yxdomain = c.bool(false);
            let dname_owner = name("sub.example.test.")?;
            let dname_target = if yxdomain {
                name(&format!("{}.example.test.", "a".repeat(60)))?
            } else {
                name("real.example.test.")?
            };
            let host = if yxdomain {
                format!("{}.{}.sub.example.test.", "b".repeat(60), "c".repeat(60))
            } else {
                "leaf.sub.example.test.".to_owned()
            };
            let mut m = LookupMachine::new(
                LookupMode::Resolve {
                    host,
                    port: 443,
                    address_family: AddressFamily::Ipv4Only,
                },
                Some(base_now.saturating_add(Duration::from_secs(5))),
                current,
                machine_cfg,
            );
            let out = run_lookup_loop(
                &mut m,
                &mut cache,
                &mut tracker,
                &mut rng,
                base_now,
                wall_now,
                |_, _, q, _| {
                    if let Some((rc, ans, auth)) = hierarchy.answer_subquery(q, false)? {
                        return Ok(ReplyAction::Udp(encode_reply(
                            q,
                            rc,
                            false,
                            ans,
                            auth,
                            Vec::new(),
                        )?));
                    }
                    let q0 = &q.questions[0];
                    if q0.qname.to_lowercase() == name("leaf.real.example.test.")? {
                        let rr = a_rr(&q0.qname, 120, Ipv4Addr::new(192, 0, 2, 88));
                        let sig = hierarchy.sign_rrset(
                            &example,
                            &hierarchy.example_key,
                            std::slice::from_ref(&rr),
                            BASE_EXPIRATION,
                        )?;
                        return Ok(ReplyAction::Udp(encode_reply(
                            q,
                            Rcode::NoError,
                            false,
                            vec![rr, sig],
                            Vec::new(),
                            Vec::new(),
                        )?));
                    }
                    let dname = Record::new(
                        dname_owner.clone(),
                        DnsClass::In,
                        120,
                        Rdata::Dname(dname_target.clone()),
                    );
                    let dsig = hierarchy.sign_rrset(
                        &example,
                        &hierarchy.example_key,
                        std::slice::from_ref(&dname),
                        BASE_EXPIRATION,
                    )?;
                    let mut ans = vec![dname, dsig];
                    if yxdomain {
                        return Ok(ReplyAction::Udp(encode_reply(
                            q,
                            Rcode::YxDomain,
                            false,
                            ans,
                            Vec::new(),
                            Vec::new(),
                        )?));
                    }
                    if include_synth {
                        ans.push(Record::new(
                            q0.qname.clone(),
                            DnsClass::In,
                            120,
                            Rdata::Cname(name("leaf.real.example.test.")?),
                        ));
                    }
                    Ok(ReplyAction::Udp(encode_reply(
                        q,
                        Rcode::NoError,
                        false,
                        ans,
                        Vec::new(),
                        Vec::new(),
                    )?))
                },
            )?;
            let _ = out;
        }
        _ => {
            // Signed CNAME to unsigned.example.test. (Insecure with signed_ttl_cap) or local route.
            let target_host = if c.bool(true) {
                name("u.unsigned.example.test.")?
            } else {
                name("svc.cluster.local.")?
            };
            let is_local = is_dot_local(&target_host);
            let mut m = LookupMachine::new(
                LookupMode::Resolve {
                    host: if is_local {
                        "api.svc.cluster.local.".to_owned()
                    } else {
                        "hop.example.test.".to_owned()
                    },
                    port: 443,
                    address_family: AddressFamily::Ipv4Only,
                },
                Some(base_now.saturating_add(Duration::from_secs(5))),
                current,
                machine_cfg,
            );
            let out = run_lookup_loop(
                &mut m,
                &mut cache,
                &mut tracker,
                &mut rng,
                base_now,
                wall_now,
                |_, _, q, _| {
                    if let Some((rc, ans, auth)) = hierarchy.answer_subquery(q, false)? {
                        return Ok(ReplyAction::Udp(encode_reply(
                            q,
                            rc,
                            true,
                            ans,
                            auth,
                            Vec::new(),
                        )?));
                    }
                    let q0 = &q.questions[0];
                    if q0.qname.to_lowercase() == name("hop.example.test.")? {
                        let cname = Record::new(
                            q0.qname.clone(),
                            DnsClass::In,
                            300,
                            Rdata::Cname(target_host.clone()),
                        );
                        let sig = hierarchy.sign_rrset(
                            &example,
                            &hierarchy.example_key,
                            std::slice::from_ref(&cname),
                            BASE_WALL_SECS + 30,
                        )?;
                        Ok(ReplyAction::Udp(encode_reply(
                            q,
                            Rcode::NoError,
                            true,
                            vec![cname, sig],
                            Vec::new(),
                            Vec::new(),
                        )?))
                    } else if is_local {
                        let rr = a_rr(&q0.qname, 120, Ipv4Addr::new(10, 96, 0, 1));
                        let sig = hierarchy.sign_rrset(
                            &name("svc.cluster.local.")?,
                            &hierarchy.corp_key,
                            std::slice::from_ref(&rr),
                            BASE_EXPIRATION,
                        )?;
                        Ok(ReplyAction::Udp(encode_reply(
                            q,
                            Rcode::NoError,
                            true,
                            vec![rr, sig],
                            Vec::new(),
                            Vec::new(),
                        )?))
                    } else {
                        let rr = a_rr(&q0.qname, 300, Ipv4Addr::new(192, 0, 2, 91));
                        Ok(ReplyAction::Udp(encode_reply(
                            q,
                            Rcode::NoError,
                            true,
                            vec![rr],
                            Vec::new(),
                            Vec::new(),
                        )?))
                    }
                },
            )?;
            let _ = out;
        }
    }

    Ok(())
}

/// Track 3: `LookupMode::ServiceBinding` (`SVCB`/`HTTPS`) under DNSSEC:
/// `Secure` ServiceMode/AliasMode, `Insecure` forged-`AD` override,
/// unvalidated Additional-section glue suppression, RFC 9460 §3.1
/// `suppressed_protected_failure`, and `Bogus` fail-closed.
pub fn check_dnssec_service_binding(data: &[u8]) -> Result<(), String> {
    let mut c = Cursor::new(data);
    let hierarchy = SignedHierarchy::new(c.u8(13));
    let scenario = c.u8(0) % 5;
    let s_udp = udp_server([198, 51, 100, 1], 53)?;
    let s_dot = dot_server([198, 51, 100, 2], 853, "dns.example.test")?;
    let base_now = MonoTime::ZERO.saturating_add(Duration::from_secs(10));
    let wall_now = UnixTime::from_secs(i64::from(BASE_WALL_SECS));
    let example = name("example.test.")?;

    let servers = if scenario == 3 {
        vec![s_dot.clone(), s_udp.clone()]
    } else {
        vec![s_udp.clone()]
    };
    let mut cfg = DnsConfig {
        name_servers: servers,
        options: LookupOptions {
            attempts: 1,
            timeout: Duration::from_millis(500),
            trust_ad: true,
            rotate: false,
            ..Default::default()
        },
        ..Default::default()
    }
    .with_dnssec(DnssecPolicy::Validate)
    .with_dnssec_trust_anchors([hierarchy.root_anchor()?]);
    cfg.options.trust_ad = true;
    let current = CurrentSystemConfig {
        snapshot: Arc::new(SystemConfigSnapshot {
            hosts: HostsTable::default(),
            config: cfg,
        }),
        view: EndpointView::new(),
        generation: 1,
    };
    let machine_cfg =
        LookupMachineConfig::default().with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));
    let mut cache = DnsCache::new(DnsCacheConfig::default().with_max_entries(32));
    let mut tracker = ServerTracker::new();
    let mut rng = SeededRng::new(u64::from(c.u32(77)));

    let host = if scenario == 1 {
        "svc.unsigned.example.test.".to_owned()
    } else {
        "svc.example.test.".to_owned()
    };
    let mut m = LookupMachine::new(
        LookupMode::ServiceBinding {
            host,
            port: None,
            scheme: ServiceBindingScheme::Https,
        },
        Some(base_now.saturating_add(Duration::from_secs(5))),
        current,
        machine_cfg,
    );

    let out = run_lookup_loop(
        &mut m,
        &mut cache,
        &mut tracker,
        &mut rng,
        base_now,
        wall_now,
        |srv, _, q, _| {
            if scenario == 3 && srv.addr == s_dot.addr {
                return Ok(ReplyAction::Error(DnsError::UnexpectedEof));
            }
            if let Some((rc, ans, auth)) = hierarchy.answer_subquery(q, false)? {
                return Ok(ReplyAction::Udp(encode_reply(
                    q,
                    rc,
                    true,
                    ans,
                    auth,
                    Vec::new(),
                )?));
            }
            let q0 = &q.questions[0];
            let target = name("edge.example.test.")?;
            let is_target_query = q0.qname.to_lowercase() == target;
            let https_rr = Record::new(
                q0.qname.clone(),
                DnsClass::In,
                120,
                Rdata::Https(SvcbRecord {
                    priority: if is_target_query || c.bool(true) {
                        1
                    } else {
                        0
                    },
                    target_name: if is_target_query {
                        Name::root()
                    } else {
                        target.clone()
                    },
                    params: vec![SvcParam::Alpn(vec![b"h2".to_vec()])],
                }),
            );
            match scenario {
                0 => {
                    // Secure HTTPS ServiceMode/AliasMode with optional untrusted Additional glue.
                    let sig = hierarchy.sign_rrset(
                        &example,
                        &hierarchy.example_key,
                        std::slice::from_ref(&https_rr),
                        BASE_EXPIRATION,
                    )?;
                    let glue = a_rr(&target, 120, Ipv4Addr::new(192, 0, 2, 123));
                    Ok(ReplyAction::Udp(encode_reply(
                        q,
                        Rcode::NoError,
                        false,
                        vec![https_rr, sig],
                        Vec::new(),
                        vec![glue],
                    )?))
                }
                1 => {
                    // Insecure HTTPS with forged upstream AD=1 -> authenticated_data must be false.
                    Ok(ReplyAction::Udp(encode_reply(
                        q,
                        Rcode::NoError,
                        true,
                        vec![https_rr],
                        Vec::new(),
                        Vec::new(),
                    )?))
                }
                2 => {
                    // Unvalidated Additional-section glue must not be trusted.
                    let sig = hierarchy.sign_rrset(
                        &example,
                        &hierarchy.example_key,
                        std::slice::from_ref(&https_rr),
                        BASE_EXPIRATION,
                    )?;
                    let glue_a = a_rr(&target, 120, Ipv4Addr::new(192, 0, 2, 200));
                    let glue_https = Record::new(
                        target.clone(),
                        DnsClass::In,
                        120,
                        Rdata::Https(SvcbRecord {
                            priority: 1,
                            target_name: Name::root(),
                            params: vec![SvcParam::Alpn(vec![b"h3".to_vec()])],
                        }),
                    );
                    Ok(ReplyAction::Udp(encode_reply(
                        q,
                        Rcode::NoError,
                        false,
                        vec![https_rr, sig],
                        Vec::new(),
                        vec![glue_a, glue_https],
                    )?))
                }
                3 => {
                    // Protected DoT failed; unprotected UDP sibling returns unsigned negative.
                    let soa = soa_rr(&example, 60, 60)?;
                    Ok(ReplyAction::Udp(encode_reply(
                        q,
                        Rcode::NoError,
                        false,
                        Vec::new(),
                        vec![soa],
                        Vec::new(),
                    )?))
                }
                _ => {
                    // Bogus HTTPS must fail closed.
                    let mut sig = hierarchy.sign_rrset(
                        &example,
                        &hierarchy.example_key,
                        std::slice::from_ref(&https_rr),
                        BASE_EXPIRATION,
                    )?;
                    if let Rdata::Rrsig(ref mut r) = sig.rdata
                        && let Some(first) = r.signature.first_mut()
                    {
                        *first ^= 0x77;
                    }
                    Ok(ReplyAction::Udp(encode_reply(
                        q,
                        Rcode::NoError,
                        true,
                        vec![https_rr, sig],
                        Vec::new(),
                        Vec::new(),
                    )?))
                }
            }
        },
    )?;

    match scenario {
        0 | 2 => {
            if let LookupResult::ServiceBinding(Ok(ans)) = &out.finish {
                if !ans.authenticated_data {
                    return Err("Secure HTTPS answer lost authenticated_data=true".to_owned());
                }
                if !ans.additional_addresses.is_empty() {
                    return Err(
                        "unvalidated Additional glue leaked under DNSSEC Validate".to_owned()
                    );
                }
            }
        }
        1 => {
            if let LookupResult::ServiceBinding(Ok(ans)) = &out.finish
                && ans.authenticated_data
            {
                return Err("Insecure HTTPS answer trusted forged upstream AD=1".to_owned());
            }
        }
        3 => {
            if let LookupResult::ServiceBinding(Ok(_)) = &out.finish {
                return Err(
                    "suppressed_protected_failure masked DoT failure with Insecure reply"
                        .to_owned(),
                );
            }
        }
        _ => {
            if !matches!(
                out.finish,
                LookupResult::ServiceBinding(Err(AioductError::Dns(DnsError::DnssecValidation(_))))
            ) {
                return Err(format!(
                    "Bogus HTTPS did not fail closed with DnssecValidation: {:?}",
                    out.finish
                ));
            }
        }
    }

    Ok(())
}

/// Track 4: DoH `Age` SOA subtraction ordering under DNSSEC and adversarial
/// raw-wire responses on both initial queries and `DS`/`DNSKEY` sub-queries.
pub fn check_dnssec_doh_age_and_raw_wire(data: &[u8]) -> Result<(), String> {
    let mut c = Cursor::new(data);
    let hierarchy = SignedHierarchy::new(c.u8(19));
    let mode_sel = c.u8(0) % 3;
    let s1 = if mode_sel == 0 {
        doh_server([198, 51, 100, 3], 443, "https://dns.example.test/dns-query")?
    } else {
        udp_server([198, 51, 100, 1], 53)?
    };
    let base_now = MonoTime::ZERO.saturating_add(Duration::from_secs(10));
    let wall_now = UnixTime::from_secs(i64::from(BASE_WALL_SECS));

    let cfg = DnsConfig {
        name_servers: vec![s1],
        options: LookupOptions {
            attempts: 1,
            timeout: Duration::from_millis(300),
            ..Default::default()
        },
        ..Default::default()
    }
    .with_dnssec(DnssecPolicy::Validate)
    .with_dnssec_trust_anchors([hierarchy.root_anchor()?]);
    let current = CurrentSystemConfig {
        snapshot: Arc::new(SystemConfigSnapshot {
            hosts: HostsTable::default(),
            config: cfg,
        }),
        view: EndpointView::new(),
        generation: 1,
    };
    let mut cache = DnsCache::new(DnsCacheConfig::default().with_max_entries(16));
    let mut tracker = ServerTracker::new();
    let mut rng = SeededRng::new(u64::from(c.u32(55)));

    if mode_sel == 0 {
        // DoH Age subtraction must happen after DNSSEC verifies the signed SOA RDATA.
        let age_secs = c.u32(30) % 400;
        let machine_cfg =
            LookupMachineConfig::default().with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict()));
        let mut m = LookupMachine::new(
            LookupMode::Endpoints {
                host: "aged.example.test.".to_owned(),
                port: 443,
                address_family: AddressFamily::Ipv4Only,
                selection: EndpointSelection::Initial,
            },
            Some(base_now.saturating_add(Duration::from_secs(5))),
            current,
            machine_cfg,
        );
        let example = name("example.test.")?;
        let out = run_lookup_loop(
            &mut m,
            &mut cache,
            &mut tracker,
            &mut rng,
            base_now,
            wall_now,
            |_, _, q, _| {
                if let Some((rc, ans, auth)) = hierarchy.answer_subquery(q, false)? {
                    return Ok(ReplyAction::Doh {
                        packet: encode_reply(q, rc, false, ans, auth, Vec::new())?,
                        age_secs,
                    });
                }
                let soa = soa_rr(&example, 300, 120)?;
                let soa_sig = hierarchy.sign_rrset(
                    &example,
                    &hierarchy.example_key,
                    std::slice::from_ref(&soa),
                    BASE_EXPIRATION,
                )?;
                let nsec = Record::new(
                    example.clone(),
                    DnsClass::In,
                    300,
                    Rdata::Nsec(NsecRecord::from_types(
                        name("zzzz.example.test.")?,
                        &[
                            RecordType::Soa,
                            RecordType::Ns,
                            RecordType::Nsec,
                            RecordType::Rrsig,
                        ],
                    )),
                );
                let nsec_sig = hierarchy.sign_rrset(
                    &example,
                    &hierarchy.example_key,
                    std::slice::from_ref(&nsec),
                    BASE_EXPIRATION,
                )?;
                Ok(ReplyAction::Doh {
                    packet: encode_reply(
                        q,
                        Rcode::NxDomain,
                        false,
                        Vec::new(),
                        vec![soa, soa_sig, nsec, nsec_sig],
                        Vec::new(),
                    )?,
                    age_secs,
                })
            },
        )?;
        if !out
            .answers
            .iter()
            .any(|(o, _)| matches!(o, EndpointOutcome::NxDomain))
        {
            return Err(format!(
                "DoH Age={age_secs} broke Secure NXDOMAIN validation: {:?}",
                out.answers
            ));
        }
        return Ok(());
    }

    // Raw-wire mutation fuzzing with permissive or strict MockDnssecCrypto.
    let crypto: Arc<dyn crate::dns::dnssec::DnssecCrypto> = if c.bool(true) {
        Arc::new(MockDnssecCrypto::permissive())
    } else {
        Arc::new(MockDnssecCrypto::strict())
    };
    let machine_cfg = LookupMachineConfig::default().with_dnssec_crypto(crypto);
    let mode = if mode_sel == 1 {
        LookupMode::Resolve {
            host: "app.example.test.".to_owned(),
            port: 443,
            address_family: AddressFamily::Any,
        }
    } else {
        LookupMode::ServiceBinding {
            host: "svc.example.test.".to_owned(),
            port: None,
            scheme: ServiceBindingScheme::Https,
        }
    };
    let mut m = LookupMachine::new(
        mode,
        Some(base_now.saturating_add(Duration::from_secs(3))),
        current,
        machine_cfg,
    );
    let raw = c.rest();
    let _out = run_lookup_loop(
        &mut m,
        &mut cache,
        &mut tracker,
        &mut rng,
        base_now,
        wall_now,
        |_, _, q, _| {
            let pkt = if let Ok(mut decoded) = decode_message_resilient(raw, WireMode::Unicast) {
                decoded.header.id = q.header.id;
                decoded.header.qr = true;
                decoded.header.opcode = q.header.opcode;
                decoded.questions = q.questions.clone();
                encode_message(&decoded, WireMode::Unicast).unwrap_or_else(|_| raw.to_vec())
            } else {
                raw.to_vec()
            };
            Ok(ReplyAction::Udp(pkt))
        },
    )?;
    Ok(())
}
