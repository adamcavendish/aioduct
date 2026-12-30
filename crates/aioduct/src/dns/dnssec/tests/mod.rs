use std::cmp::Ordering;
use std::net::Ipv4Addr;
use std::slice;

use super::algorithms::{
    DNSSEC_ALG_ECDSAP256SHA256, DNSSEC_ALG_ECDSAP384SHA384, DNSSEC_ALG_ED25519,
    DNSSEC_ALG_RSASHA256, DNSSEC_ALG_RSASHA512, DS_DIGEST_SHA1, DS_DIGEST_SHA256, DS_DIGEST_SHA384,
    DnssecCrypto, DsDigestAlgorithm, DsSelection, MockDnssecCrypto, SelectedDs,
    SignatureVerifyOutcome, ct_eq, is_supported_signing_algorithm, parse_rsa_dnskey_components,
    select_preferred_ds_records,
};
use super::nsec::{
    NsecDelegationOutcome, NsecProofOutcome, VerifiedNsec, find_nsec_wildcard_proof_entry,
    next_closer_name, nsec_covers, verify_nsec_insecure_delegation, verify_nsec_nodata,
    verify_nsec_nxdomain,
};
use super::nsec3::{
    Nsec3DelegationOutcome, Nsec3HashBudget, Nsec3ProofOutcome, Nsec3VerifyCtx, VerifiedNsec3,
    decode_base32hex, encode_base32hex, nsec3_hash, verify_nsec3_insecure_delegation,
    verify_nsec3_nodata, verify_nsec3_nxdomain, verify_nsec3_wildcard_expansion,
};
use super::rrsig::{
    DnskeyAuthOutcome, RrsetTarget, RrsigBudget, RrsigVerifyOutcome, VerifiedRrsetMeta, VerifyCtx,
    WildcardPolicy, check_rrsig_time_window, verify_dnskey_rrset_against_ds,
    verify_dnskey_rrset_against_trust_anchors, verify_rrset_signatures,
};
use super::trust_anchor::{
    IANA_ROOT_KSK_2017_KEY_TAG, IANA_ROOT_KSK_2024_KEY_TAG, compute_ds_digest,
};
use super::{
    BogusReason, CanonicalName, DnssecAction, DnssecValidatorMachine, InsecureReason,
    SecurityStatus, TrustAnchor, TrustAnchorKind, TrustAnchorStore, ValidatedAnswerKind,
    ValidatedZoneKeys, ValidationLimits, ValidationReport, VerifiedZoneUpdate, ZoneTrust,
    ZoneTrustSnapshot,
};
use crate::core::time::UnixTime;
use crate::dns::DnsWireKind;
use crate::dns::wire::{
    DNSKEY_FLAG_REVOKE, DNSKEY_FLAG_SEP, DNSKEY_FLAG_ZONE, DNSKEY_PROTOCOL_DNSSEC, DnsClass,
    DnskeyRecord, DsRecord, Header, Message, NSEC3_FLAG_OPT_OUT, NSEC3_HASH_SHA1, Name,
    Nsec3Record, NsecRecord, Opcode, OptRecord, Question, Rcode, Rdata, Record, RecordType,
    RrsigRecord, SoaRecord, encode_rrsig_signed_data,
};

const MOCK_CRYPTO: MockDnssecCrypto = MockDnssecCrypto::strict();

struct MockSignParams<'a> {
    zone: &'a Name,
    key: &'a DnskeyRecord,
    owner: &'a Name,
    orig_ttl: u32,
    rrsig_ttl: u32,
    labels: u8,
    inception: u32,
    expiration: u32,
}

fn name(s: &str) -> Name {
    Name::from_ascii(s).expect("valid test DNS name")
}

fn in_rr(owner: &Name, ttl: u32, rdata: Rdata) -> Record {
    Record {
        name: owner.clone(),
        class: DnsClass::In,
        cache_flush: false,
        raw_ttl: ttl,
        rdata,
    }
}

fn make_dnskey(flags: u16, algorithm: u8, seed: u8) -> DnskeyRecord {
    DnskeyRecord {
        flags,
        protocol: DNSKEY_PROTOCOL_DNSSEC,
        algorithm,
        public_key: vec![seed; 32],
    }
}

fn sign_rrset_mock(params: MockSignParams<'_>, rrset: &[Record]) -> Record {
    let MockSignParams {
        zone,
        key,
        owner,
        orig_ttl,
        rrsig_ttl,
        labels,
        inception,
        expiration,
    } = params;
    let mut rrsig = RrsigRecord {
        type_covered: rrset[0].rtype(),
        algorithm: key.algorithm,
        labels,
        orig_ttl,
        expiration,
        inception,
        key_tag: key.key_tag(),
        signer_name: zone.to_lowercase(),
        signature: Vec::new(),
    };
    let refs: Vec<&Record> = rrset.iter().collect();
    let signed_data =
        encode_rrsig_signed_data(owner, DnsClass::In, &rrsig, &refs).expect("signed data");
    rrsig.signature = MockDnssecCrypto::sign(key.algorithm, &key.public_key, &signed_data);
    in_rr(owner, rrsig_ttl, Rdata::Rrsig(rrsig))
}

fn make_response(
    qname: &Name,
    qtype: RecordType,
    rcode: Rcode,
    answers: Vec<Record>,
    authorities: Vec<Record>,
) -> Message {
    Message {
        header: Header {
            id: 0x1234,
            qr: true,
            opcode: Opcode::Query,
            aa: true,
            tc: false,
            rd: true,
            ra: true,
            z: false,
            ad: false,
            cd: true,
            rcode,
            qdcount: 1,
            ancount: answers.len() as u16,
            nscount: authorities.len() as u16,
            arcount: 0,
        },
        questions: vec![Question {
            qname: qname.clone(),
            qtype,
            qclass: DnsClass::In,
            unicast_response: false,
        }],
        answers,
        authorities,
        additionals: Vec::new(),
        edns: None,
    }
}

fn decode_hex(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    assert_eq!(clean.len() % 2, 0);
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn make_soa(owner: &Name) -> Record {
    in_rr(
        owner,
        300,
        Rdata::Soa(SoaRecord {
            mname: name("ns1.example."),
            rname: name("hostmaster.example."),
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum: 300,
        }),
    )
}

#[derive(Clone)]
struct OwnedNsec {
    owner: Name,
    record: NsecRecord,
    ttl: u32,
}

impl OwnedNsec {
    fn as_verified(&self) -> VerifiedNsec<'_> {
        VerifiedNsec {
            owner: &self.owner,
            record: &self.record,
            ttl: self.ttl,
        }
    }
}

#[derive(Clone)]
struct OwnedNsec3 {
    owner: Name,
    record: Nsec3Record,
    ttl: u32,
}

impl OwnedNsec3 {
    fn as_verified(&self) -> VerifiedNsec3<'_> {
        VerifiedNsec3 {
            owner: &self.owner,
            record: &self.record,
            ttl: self.ttl,
        }
    }
}

fn make_nsec3_owner(zone: &Name, digest: &[u8; 20]) -> Name {
    let label = encode_base32hex(digest);
    zone.prepend_label(label.as_bytes())
        .expect("valid NSEC3 owner")
}

fn make_nsec3_record(
    hash_algorithm: u8,
    flags: u8,
    iterations: u16,
    salt: Vec<u8>,
    next_hashed_owner_name: Vec<u8>,
    types: &[RecordType],
) -> Nsec3Record {
    Nsec3Record {
        hash_algorithm,
        flags,
        iterations,
        salt,
        next_hashed_owner_name,
        type_bit_maps: NsecRecord::from_types(Name::root(), types).type_bit_maps,
    }
}

// ── End-to-end Sans-IO DnssecValidatorMachine tests ─────────────────────────

struct MockHierarchy {
    root_ksk: DnskeyRecord,
    root_zsk: DnskeyRecord,
    com_ksk: DnskeyRecord,
    com_zsk: DnskeyRecord,
    ex_ksk: DnskeyRecord,
    ex_zsk: DnskeyRecord,
    net_ksk: DnskeyRecord,
    net_zsk: DnskeyRecord,
    now: UnixTime,
    inception: u32,
    expiration: u32,
}

impl MockHierarchy {
    fn new() -> Self {
        Self {
            root_ksk: make_dnskey(DNSKEY_FLAG_ZONE | DNSKEY_FLAG_SEP, DNSSEC_ALG_ED25519, 1),
            root_zsk: make_dnskey(DNSKEY_FLAG_ZONE, DNSSEC_ALG_ED25519, 2),
            com_ksk: make_dnskey(DNSKEY_FLAG_ZONE | DNSKEY_FLAG_SEP, DNSSEC_ALG_ED25519, 3),
            com_zsk: make_dnskey(DNSKEY_FLAG_ZONE, DNSSEC_ALG_ED25519, 4),
            ex_ksk: make_dnskey(DNSKEY_FLAG_ZONE | DNSKEY_FLAG_SEP, DNSSEC_ALG_ED25519, 5),
            ex_zsk: make_dnskey(DNSKEY_FLAG_ZONE, DNSSEC_ALG_ED25519, 6),
            net_ksk: make_dnskey(DNSKEY_FLAG_ZONE | DNSKEY_FLAG_SEP, DNSSEC_ALG_ED25519, 7),
            net_zsk: make_dnskey(DNSKEY_FLAG_ZONE, DNSSEC_ALG_ED25519, 8),
            now: UnixTime::from_secs(1_700_000_000),
            inception: 1_699_990_000,
            expiration: 1_700_100_000,
        }
    }

    fn root_anchors(&self) -> TrustAnchorStore {
        let mut store = TrustAnchorStore::empty();
        let root = Name::root();
        let ds = DsRecord {
            key_tag: self.root_ksk.key_tag(),
            algorithm: self.root_ksk.algorithm,
            digest_type: DS_DIGEST_SHA256,
            digest: compute_ds_digest(&MOCK_CRYPTO, &root, &self.root_ksk, DS_DIGEST_SHA256)
                .unwrap(),
        };
        store.insert(TrustAnchor::from_ds(root, ds));
        store
    }

    fn sign(
        &self,
        zone: &Name,
        key: &DnskeyRecord,
        owner: &Name,
        ttl: u32,
        labels: u8,
        rrset: &[Record],
    ) -> Record {
        sign_rrset_mock(
            MockSignParams {
                zone,
                key,
                owner,
                orig_ttl: ttl,
                rrsig_ttl: ttl,
                labels,
                inception: self.inception,
                expiration: self.expiration,
            },
            rrset,
        )
    }

    fn dnskey_response(&self, zone: &Name, ksk: &DnskeyRecord, zsk: &DnskeyRecord) -> Message {
        let rrset = vec![
            in_rr(zone, 3600, Rdata::Dnskey(ksk.clone())),
            in_rr(zone, 3600, Rdata::Dnskey(zsk.clone())),
        ];
        let sig = self.sign(
            zone,
            ksk,
            zone,
            3600,
            zone.dnssec_label_count() as u8,
            &rrset,
        );
        let mut answers = rrset;
        answers.push(sig);
        make_response(
            zone,
            RecordType::Dnskey,
            Rcode::NoError,
            answers,
            Vec::new(),
        )
    }

    fn ds_response(
        &self,
        parent_zone: &Name,
        parent_zsk: &DnskeyRecord,
        child_zone: &Name,
        child_ksk: &DnskeyRecord,
    ) -> Message {
        self.ds_response_with_lifetime(
            parent_zone,
            parent_zsk,
            child_zone,
            child_ksk,
            1800,
            self.expiration,
        )
    }

    fn ds_response_with_lifetime(
        &self,
        parent_zone: &Name,
        parent_zsk: &DnskeyRecord,
        child_zone: &Name,
        child_ksk: &DnskeyRecord,
        ttl: u32,
        expiration: u32,
    ) -> Message {
        let ds = DsRecord {
            key_tag: child_ksk.key_tag(),
            algorithm: child_ksk.algorithm,
            digest_type: DS_DIGEST_SHA256,
            digest: compute_ds_digest(&MOCK_CRYPTO, child_zone, child_ksk, DS_DIGEST_SHA256)
                .unwrap(),
        };
        let rr = in_rr(child_zone, ttl, Rdata::Ds(ds));
        let sig = sign_rrset_mock(
            MockSignParams {
                zone: parent_zone,
                key: parent_zsk,
                owner: child_zone,
                orig_ttl: ttl,
                rrsig_ttl: ttl,
                labels: child_zone.dnssec_label_count() as u8,
                inception: self.inception,
                expiration,
            },
            slice::from_ref(&rr),
        );
        make_response(
            child_zone,
            RecordType::Ds,
            Rcode::NoError,
            vec![rr, sig],
            Vec::new(),
        )
    }

    fn unsigned_delegation_ds_response(
        &self,
        parent_zone: &Name,
        parent_zsk: &DnskeyRecord,
        child_zone: &Name,
    ) -> Message {
        let nsec = in_rr(
            child_zone,
            600,
            Rdata::Nsec(NsecRecord::from_types(
                parent_zone.clone(),
                &[RecordType::Ns, RecordType::Nsec, RecordType::Rrsig],
            )),
        );
        let sig = self.sign(
            parent_zone,
            parent_zsk,
            child_zone,
            600,
            child_zone.dnssec_label_count() as u8,
            slice::from_ref(&nsec),
        );
        make_response(
            child_zone,
            RecordType::Ds,
            Rcode::NoError,
            Vec::new(),
            vec![make_soa(parent_zone), nsec, sig],
        )
    }

    fn in_zone_ds_response(
        &self,
        parent_zone: &Name,
        parent_zsk: &DnskeyRecord,
        node: &Name,
    ) -> Message {
        let nsec = in_rr(
            node,
            600,
            Rdata::Nsec(NsecRecord::from_types(
                parent_zone.clone(),
                &[RecordType::A, RecordType::Nsec, RecordType::Rrsig],
            )),
        );
        let sig = self.sign(
            parent_zone,
            parent_zsk,
            node,
            600,
            node.dnssec_label_count() as u8,
            slice::from_ref(&nsec),
        );
        make_response(
            node,
            RecordType::Ds,
            Rcode::NoError,
            Vec::new(),
            vec![make_soa(parent_zone), nsec, sig],
        )
    }

    fn serve_subquery(&self, qname: &Name, rtype: RecordType) -> Message {
        let root = Name::root();
        let com = name("com.");
        let example = name("example.com.");
        let net = name("net.");
        let unsigned = name("unsigned.com.");
        match (qname.to_fqdn().as_str(), rtype) {
            (".", RecordType::Dnskey) => {
                self.dnskey_response(&root, &self.root_ksk, &self.root_zsk)
            }
            ("com.", RecordType::Ds) => {
                self.ds_response(&root, &self.root_zsk, &com, &self.com_ksk)
            }
            ("com.", RecordType::Dnskey) => {
                self.dnskey_response(&com, &self.com_ksk, &self.com_zsk)
            }
            ("example.com.", RecordType::Ds) => {
                self.ds_response(&com, &self.com_zsk, &example, &self.ex_ksk)
            }
            ("example.com.", RecordType::Dnskey) => {
                self.dnskey_response(&example, &self.ex_ksk, &self.ex_zsk)
            }
            ("net.", RecordType::Ds) => {
                self.ds_response(&root, &self.root_zsk, &net, &self.net_ksk)
            }
            ("net.", RecordType::Dnskey) => {
                self.dnskey_response(&net, &self.net_ksk, &self.net_zsk)
            }
            ("unsigned.com.", RecordType::Ds) => {
                self.unsigned_delegation_ds_response(&com, &self.com_zsk, &unsigned)
            }
            (
                "www.example.com."
                | "foo.example.com."
                | "target.example.com."
                | "missing.example.com.",
                RecordType::Ds,
            ) => self.in_zone_ds_response(&example, &self.ex_zsk, qname),
            ("target.net.", RecordType::Ds) => self.in_zone_ds_response(&net, &self.net_zsk, qname),
            other => panic!("unexpected subquery in test: {other:?}"),
        }
    }
}

fn run_machine_with<F>(
    h: &MockHierarchy,
    query: (Name, RecordType, DnsClass),
    initial: Message,
    cached: &ZoneTrustSnapshot,
    limits: ValidationLimits,
    mut responder: F,
) -> (ValidationReport, Vec<(Name, RecordType)>)
where
    F: FnMut(&Name, RecordType) -> Message,
{
    let (qname, qtype, qclass) = query;
    let mut machine = DnssecValidatorMachine::start(
        qname,
        qtype,
        qclass,
        initial,
        h.root_anchors(),
        cached,
        limits,
    );
    let mut queries = Vec::new();
    loop {
        match machine.step(h.now, &MOCK_CRYPTO) {
            DnssecAction::Finished(report) => return (report, queries),
            DnssecAction::Query { name, rtype } => {
                let reply = responder(&name, rtype);
                queries.push((name.clone(), rtype));
                machine.on_response(&name, rtype, &reply, h.now, &MOCK_CRYPTO);
            }
        }
    }
}

fn run_machine(
    h: &MockHierarchy,
    qname: Name,
    qtype: RecordType,
    initial: Message,
    cached: &ZoneTrustSnapshot,
) -> (ValidationReport, Vec<(Name, RecordType)>) {
    run_machine_with(
        h,
        (qname, qtype, DnsClass::In),
        initial,
        cached,
        ValidationLimits::default(),
        |name, rtype| h.serve_subquery(name, rtype),
    )
}

fn verify_nsec_wildcard_expansion(
    zone: &Name,
    qname: &Name,
    wildcard_source: &Name,
    nsecs: &[VerifiedNsec<'_>],
) -> NsecProofOutcome {
    if find_nsec_wildcard_proof_entry(zone, qname, wildcard_source, nsecs).is_some() {
        NsecProofOutcome::Proven
    } else {
        NsecProofOutcome::Failed
    }
}

fn verify_nsec3_wildcard_outcome(
    zone: &Name,
    qname: &Name,
    wildcard_source: &Name,
    nsec3s: &[VerifiedNsec3<'_>],
    ctx: &mut Nsec3VerifyCtx<'_>,
) -> Nsec3ProofOutcome {
    verify_nsec3_wildcard_expansion(zone, qname, wildcard_source, nsec3s, ctx).0
}

fn assert_secure_positive(status: &SecurityStatus, expected_name: &Name, expected_ttl: u32) {
    match status {
        SecurityStatus::Secure(resp) => {
            assert_eq!(
                resp.kind,
                ValidatedAnswerKind::Positive {
                    canonical_name: expected_name.clone()
                }
            );
            assert_eq!(resp.effective_ttl, expected_ttl);
            assert!(!resp.wildcard_expanded);
        }
        other => panic!("expected Secure(Positive), got {other:?}"),
    }
}

mod denial;
mod primitives;
#[cfg(all(
    feature = "dnssec",
    not(target_arch = "wasm32"),
    any(feature = "rustls-ring", feature = "rustls-aws-lc-rs")
))]
mod real_crypto;
mod validator;
mod validator_referrals_and_lifetimes;
