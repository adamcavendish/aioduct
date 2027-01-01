use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use aioduct::__fuzz::dns_machine::cache::DnsCache;
use aioduct::__fuzz::dns_machine::endpoint_types::EndpointOutcome;
use aioduct::__fuzz::dns_machine::exchange::{DnsRng, QueryTransport, QueryTransportKind};
use aioduct::__fuzz::dns_machine::fuzz_shim::{name_server_addr, name_server_new};
use aioduct::__fuzz::dns_machine::lookup::{
    ExchangeId, LookupAction, LookupEvent, LookupMachine, LookupResult, LookupTime, RouteProbeId,
};
use aioduct::__fuzz::dns_machine::servers::ServerTracker;
use aioduct::__fuzz::dns_machine::time::{MonoTime, UnixTime};
use aioduct::__fuzz::dns_machine::wire::{
    DNSKEY_FLAG_SEP, DNSKEY_FLAG_ZONE, DNSKEY_PROTOCOL_DNSSEC, DnsClass, DnskeyRecord, DsRecord,
    Header, Message, Name, NsecRecord, Rcode, Rdata, Record, RecordType, RrsigRecord, SoaRecord,
    WireMode, decode_message, encode_message, encode_rrsig_signed_data,
};
use aioduct::__fuzz::dns_machine::{
    DnsError, NameServer, NameServerProtocol, parse_doh_endpoint_url, parse_tls_server_name,
};
use aioduct::__fuzz::dnssec::{DnssecCrypto, DnssecTrustAnchor, MockDnssecCrypto};
use aioduct_fuzz_support::{ByteCursor, SeededRng as BaseSeededRng};

pub(crate) const BASE_WALL_SECS: u32 = 1_700_000_000;
pub(crate) const BASE_INCEPTION: u32 = BASE_WALL_SECS - 3_600;
pub(crate) const BASE_EXPIRATION: u32 = BASE_WALL_SECS + 3_600;
pub(crate) const MAX_LOOKUP_STEPS: usize = 160;
pub(crate) const ALG_ED25519: u8 = 15;

pub(crate) type Cursor<'a> = ByteCursor<'a>;

pub(crate) struct SeededRng(BaseSeededRng);

impl SeededRng {
    pub(crate) fn new(seed: u64) -> Self {
        Self(BaseSeededRng::new(seed))
    }
}

impl DnsRng for SeededRng {
    fn next_u16(&mut self) -> Result<u16, DnsError> {
        Ok(self.0.next_u16())
    }

    fn next_u64(&mut self) -> Result<u64, DnsError> {
        Ok(self.0.next_u64())
    }
}

pub(crate) fn name(s: &str) -> Result<Name, String> {
    Name::from_ascii(s).map_err(|e| format!("invalid static name `{s}`: {e}"))
}

pub(crate) fn make_key(seed: u8) -> DnskeyRecord {
    DnskeyRecord {
        flags: DNSKEY_FLAG_ZONE | DNSKEY_FLAG_SEP,
        protocol: DNSKEY_PROTOCOL_DNSSEC,
        algorithm: ALG_ED25519,
        public_key: vec![seed; 32],
    }
}

pub(crate) fn soa_rr(owner: &Name, ttl: u32, minimum: u32) -> Result<Record, String> {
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

pub(crate) fn a_rr(owner: &Name, ttl: u32, ip: Ipv4Addr) -> Record {
    Record::new(owner.clone(), DnsClass::In, ttl, Rdata::A(ip))
}

pub(crate) fn aaaa_rr(owner: &Name, ttl: u32, ip: Ipv6Addr) -> Record {
    Record::new(owner.clone(), DnsClass::In, ttl, Rdata::Aaaa(ip))
}

pub(crate) fn encode_reply(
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

pub(crate) fn is_special_no_leak(qname: &Name) -> bool {
    let fqdn = qname.to_lowercase().to_fqdn();
    fqdn == "onion."
        || fqdn.ends_with(".onion.")
        || fqdn == "localhost."
        || fqdn.ends_with(".localhost.")
}

pub(crate) fn udp_server(ip: [u8; 4], port: u16) -> Result<NameServer, String> {
    NameServer::udp(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port))
        .map_err(|e| format!("invalid test nameserver: {e}"))
}

pub(crate) fn dot_server(ip: [u8; 4], port: u16, sni: &str) -> Result<NameServer, String> {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port);
    let tls_server_name = Arc::new(
        parse_tls_server_name(sni).map_err(|e| format!("invalid test DoT SNI `{sni}`: {e}"))?,
    );
    Ok(name_server_new(
        addr,
        NameServerProtocol::DoT { tls_server_name },
    ))
}

pub(crate) fn doh_server(ip: [u8; 4], port: u16, url: &str) -> Result<NameServer, String> {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port);
    let endpoint = Arc::new(
        parse_doh_endpoint_url(url).map_err(|e| format!("invalid test DoH URL `{url}`: {e}"))?,
    );
    Ok(name_server_new(addr, NameServerProtocol::DoH { endpoint }))
}

type DnsReply = (Rcode, Vec<Record>, Vec<Record>);

pub(crate) struct SignedHierarchy {
    pub(crate) root_key: DnskeyRecord,
    pub(crate) test_key: DnskeyRecord,
    pub(crate) example_key: DnskeyRecord,
    pub(crate) corp_key: DnskeyRecord,
    pub(crate) local_route_key: DnskeyRecord,
    pub(crate) inception: u32,
    pub(crate) expiration: u32,
}

impl SignedHierarchy {
    pub(crate) fn new(seed: u8) -> Self {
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

    pub(crate) fn root_anchor(&self) -> Result<DnssecTrustAnchor, String> {
        let digest = MockDnssecCrypto::permissive()
            .sha256(&self.root_key.ds_digest_input(&Name::root()))
            .to_vec();
        DnssecTrustAnchor::from_ds(
            ".",
            self.root_key.key_tag(),
            self.root_key.algorithm,
            2,
            digest,
        )
        .map_err(|e| format!("root trust anchor failed: {e}"))
    }

    pub(crate) fn ds_for(&self, child: &Name, child_key: &DnskeyRecord, ttl: u32) -> Record {
        let digest = MockDnssecCrypto::permissive()
            .sha256(&child_key.ds_digest_input(child))
            .to_vec();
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

    pub(crate) fn sign_rrset(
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

    pub(crate) fn sign_rrset_with_labels(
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

    pub(crate) fn answer_subquery(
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

pub(crate) struct DrivenOutcome {
    pub(crate) answers: Vec<(EndpointOutcome, Option<MonoTime>)>,
    pub(crate) finish: LookupResult,
    pub(crate) non_mdns_queries: usize,
    pub(crate) mdns_queries: usize,
    pub(crate) subqueries: Vec<(SocketAddr, Name, RecordType)>,
}

pub(crate) enum ReplyAction {
    Udp(Vec<u8>),
    Doh { packet: Vec<u8>, age_secs: u32 },
    Error(DnsError),
}

pub(crate) fn run_lookup_loop<F>(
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
                        subqueries.push((
                            name_server_addr(&server),
                            q.qname.to_lowercase(),
                            q.qtype,
                        ));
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
                            from: name_server_addr(&server),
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
                            from: name_server_addr(&server),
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
                ReplyAction::Error(error) => {
                    machine.handle_event(
                        LookupEvent::ExchangeTransportError {
                            id,
                            server: name_server_addr(&server),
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
