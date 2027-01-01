use std::net::{Ipv4Addr, Ipv6Addr};
use std::slice;
use std::sync::Arc;

use aioduct::__fuzz::dns_machine::time::UnixTime;
use aioduct::__fuzz::dns_machine::wire::{
    DNSKEY_FLAG_SEP, DNSKEY_FLAG_ZONE, DnsClass, DnskeyRecord, DsRecord, Message,
    NSEC3_FLAG_OPT_OUT, NSEC3_HASH_SHA1, Name, NsecRecord, Rcode, Rdata, Record, RecordType,
};
use aioduct::__fuzz::dnssec::{
    BogusReason, DNSSEC_ALG_ED25519, DS_DIGEST_SHA256, DnssecAction, DnssecValidatorMachine,
    InsecureReason, MockDnssecCrypto, Nsec3HashBudget, SecurityStatus, TrustAnchor,
    TrustAnchorStore, ValidatedZoneKeys, ValidationLimits, ZoneTrust, ZoneTrustSnapshot,
    compute_ds_digest, nsec3_hash,
};

use crate::common::*;
use crate::subquery::run_structured_subquery_scenario;

pub(crate) struct FuzzHierarchy {
    pub(crate) root_ksk: DnskeyRecord,
    pub(crate) root_zsk: DnskeyRecord,
    pub(crate) com_ksk: DnskeyRecord,
    pub(crate) com_zsk: DnskeyRecord,
    pub(crate) ex_ksk: DnskeyRecord,
    pub(crate) ex_zsk: DnskeyRecord,
    pub(crate) net_ksk: DnskeyRecord,
    pub(crate) net_zsk: DnskeyRecord,
    pub(crate) now: UnixTime,
    pub(crate) inception: u32,
    pub(crate) expiration: u32,
    pub(crate) crypto: MockDnssecCrypto,
}

impl FuzzHierarchy {
    pub(crate) fn new(now_secs: u32) -> Self {
        Self {
            root_ksk: make_dnskey(DNSKEY_FLAG_ZONE | DNSKEY_FLAG_SEP, DNSSEC_ALG_ED25519, 1),
            root_zsk: make_dnskey(DNSKEY_FLAG_ZONE, DNSSEC_ALG_ED25519, 2),
            com_ksk: make_dnskey(DNSKEY_FLAG_ZONE | DNSKEY_FLAG_SEP, DNSSEC_ALG_ED25519, 3),
            com_zsk: make_dnskey(DNSKEY_FLAG_ZONE, DNSSEC_ALG_ED25519, 4),
            ex_ksk: make_dnskey(DNSKEY_FLAG_ZONE | DNSKEY_FLAG_SEP, DNSSEC_ALG_ED25519, 5),
            ex_zsk: make_dnskey(DNSKEY_FLAG_ZONE, DNSSEC_ALG_ED25519, 6),
            net_ksk: make_dnskey(DNSKEY_FLAG_ZONE | DNSKEY_FLAG_SEP, DNSSEC_ALG_ED25519, 7),
            net_zsk: make_dnskey(DNSKEY_FLAG_ZONE, DNSSEC_ALG_ED25519, 8),
            now: UnixTime::from_secs(i64::from(now_secs)),
            inception: now_secs.saturating_sub(10_000),
            expiration: now_secs.saturating_add(100_000),
            crypto: MockDnssecCrypto::strict(),
        }
    }

    pub(crate) fn root_anchors(&self) -> TrustAnchorStore {
        let mut store = TrustAnchorStore::empty();
        let root = Name::root();
        if let Some(digest) =
            compute_ds_digest(&self.crypto, &root, &self.root_ksk, DS_DIGEST_SHA256)
        {
            store.insert(TrustAnchor::from_ds(
                root,
                DsRecord {
                    key_tag: self.root_ksk.key_tag(),
                    algorithm: self.root_ksk.algorithm,
                    digest_type: DS_DIGEST_SHA256,
                    digest,
                },
            ));
        }
        store
    }

    pub(crate) fn sign(
        &self,
        zone: &Name,
        key: &DnskeyRecord,
        owner: &Name,
        ttl: u32,
        labels: u8,
        rrset: &[Record],
    ) -> Record {
        sign_rrset(
            SignParams {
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
        .unwrap_or_else(|| in_rr(owner, ttl, Rdata::A(Ipv4Addr::UNSPECIFIED)))
    }

    pub(crate) fn dnskey_response(
        &self,
        zone: &Name,
        ksk: &DnskeyRecord,
        zsk: &DnskeyRecord,
    ) -> Message {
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
            DnsClass::In,
            Rcode::NoError,
            answers,
            Vec::new(),
        )
    }

    pub(crate) fn ds_response(
        &self,
        parent: &Name,
        parent_zsk: &DnskeyRecord,
        child: &Name,
        child_ksk: &DnskeyRecord,
        corrupt_digest: bool,
    ) -> Message {
        let mut digest =
            compute_ds_digest(&self.crypto, child, child_ksk, DS_DIGEST_SHA256).unwrap_or_default();
        if corrupt_digest && let Some(b) = digest.first_mut() {
            *b ^= 0xFF;
        }
        let ds = DsRecord {
            key_tag: child_ksk.key_tag(),
            algorithm: child_ksk.algorithm,
            digest_type: DS_DIGEST_SHA256,
            digest,
        };
        let rr = in_rr(child, 1800, Rdata::Ds(ds));
        let sig = self.sign(
            parent,
            parent_zsk,
            child,
            1800,
            child.dnssec_label_count() as u8,
            slice::from_ref(&rr),
        );
        make_response(
            child,
            RecordType::Ds,
            DnsClass::In,
            Rcode::NoError,
            vec![rr, sig],
            Vec::new(),
        )
    }

    pub(crate) fn unsigned_ds_nsec(
        &self,
        parent: &Name,
        parent_zsk: &DnskeyRecord,
        child: &Name,
    ) -> Message {
        let nsec = in_rr(
            child,
            600,
            Rdata::Nsec(NsecRecord::from_types(
                parent.clone(),
                &[RecordType::Ns, RecordType::Nsec, RecordType::Rrsig],
            )),
        );
        let sig = self.sign(
            parent,
            parent_zsk,
            child,
            600,
            child.dnssec_label_count() as u8,
            slice::from_ref(&nsec),
        );
        make_response(
            child,
            RecordType::Ds,
            DnsClass::In,
            Rcode::NoError,
            Vec::new(),
            vec![make_soa(parent), nsec, sig],
        )
    }

    pub(crate) fn in_zone_ds_nsec(
        &self,
        parent: &Name,
        parent_zsk: &DnskeyRecord,
        node: &Name,
    ) -> Message {
        let nsec = in_rr(
            node,
            600,
            Rdata::Nsec(NsecRecord::from_types(
                parent.clone(),
                &[RecordType::A, RecordType::Nsec, RecordType::Rrsig],
            )),
        );
        let sig = self.sign(
            parent,
            parent_zsk,
            node,
            600,
            node.dnssec_label_count() as u8,
            slice::from_ref(&nsec),
        );
        make_response(
            node,
            RecordType::Ds,
            DnsClass::In,
            Rcode::NoError,
            Vec::new(),
            vec![make_soa(parent), nsec, sig],
        )
    }

    pub(crate) fn unsigned_ds_nsec3_opt_out(
        &self,
        parent: &Name,
        parent_zsk: &DnskeyRecord,
        child: &Name,
        iters: u16,
    ) -> Message {
        let mut budget = Nsec3HashBudget {
            max_iterations: 20,
            max_hash_ops: 256,
            used_hash_ops: 0,
        };
        let parent_h = nsec3_hash(&self.crypto, parent, b"", iters, &mut budget).unwrap_or([0; 20]);
        let child_h = nsec3_hash(&self.crypto, child, b"", iters, &mut budget).unwrap_or([1; 20]);
        let parent_owner = make_nsec3_owner(parent, &parent_h).unwrap_or_else(|| parent.clone());
        let cover_owner = make_nsec3_owner(parent, &parent_h).unwrap_or_else(|| parent.clone());
        let nsec3 = in_rr(
            &cover_owner,
            600,
            Rdata::Nsec3(make_nsec3_record(
                NSEC3_HASH_SHA1,
                NSEC3_FLAG_OPT_OUT,
                iters,
                Vec::new(),
                parent_h.to_vec(),
                &[RecordType::Soa, RecordType::Ns, RecordType::Dnskey],
            )),
        );
        let _ = (parent_owner, child_h);
        let sig = self.sign(
            parent,
            parent_zsk,
            &cover_owner,
            600,
            cover_owner.dnssec_label_count() as u8,
            slice::from_ref(&nsec3),
        );
        make_response(
            child,
            RecordType::Ds,
            DnsClass::In,
            Rcode::NoError,
            Vec::new(),
            vec![make_soa(parent), nsec3, sig],
        )
    }

    pub(crate) fn serve_subquery(
        &self,
        name: &Name,
        rtype: RecordType,
        corrupt_ds: bool,
        use_opt_out: bool,
        nsec3_iters: u16,
    ) -> Message {
        let root = Name::root();
        let com = Name::from_ascii("com.").unwrap_or_else(|_| Name::root());
        let ex = Name::from_ascii("example.com.").unwrap_or_else(|_| Name::root());
        let net = Name::from_ascii("net.").unwrap_or_else(|_| Name::root());
        let unsigned = Name::from_ascii("unsigned.com.").unwrap_or_else(|_| Name::root());
        match (name.to_fqdn().as_str(), rtype) {
            (".", RecordType::Dnskey) => {
                self.dnskey_response(&root, &self.root_ksk, &self.root_zsk)
            }
            ("com.", RecordType::Ds) => {
                self.ds_response(&root, &self.root_zsk, &com, &self.com_ksk, false)
            }
            ("com.", RecordType::Dnskey) => {
                self.dnskey_response(&com, &self.com_ksk, &self.com_zsk)
            }
            ("example.com.", RecordType::Ds) => {
                self.ds_response(&com, &self.com_zsk, &ex, &self.ex_ksk, corrupt_ds)
            }
            ("example.com.", RecordType::Dnskey) => {
                self.dnskey_response(&ex, &self.ex_ksk, &self.ex_zsk)
            }
            ("net.", RecordType::Ds) => {
                self.ds_response(&root, &self.root_zsk, &net, &self.net_ksk, false)
            }
            ("net.", RecordType::Dnskey) => {
                self.dnskey_response(&net, &self.net_ksk, &self.net_zsk)
            }
            ("unsigned.com.", RecordType::Ds) => {
                if use_opt_out {
                    self.unsigned_ds_nsec3_opt_out(&com, &self.com_zsk, &unsigned, nsec3_iters)
                } else {
                    self.unsigned_ds_nsec(&com, &self.com_zsk, &unsigned)
                }
            }
            _ => {
                if name.is_subdomain_of(&net) {
                    self.in_zone_ds_nsec(&net, &self.net_zsk, name)
                } else if name.is_subdomain_of(&ex) {
                    self.in_zone_ds_nsec(&ex, &self.ex_zsk, name)
                } else {
                    self.in_zone_ds_nsec(&com, &self.com_zsk, name)
                }
            }
        }
    }
}

/// Fuzz the full [`DnssecValidatorMachine`] with a signed multi-tier zone
/// hierarchy covering positive A/AAAA/NSEC/ANY, wildcards, NXDOMAIN/NODATA
/// (NSEC and NSEC3/Opt-Out), CNAME chains, DNAME/YXDOMAIN synthesis, cached
/// `ZoneTrustSnapshot`, clock jumps, subquery failures, and mismatched replies.
pub(crate) fn check_dnssec_validator_structured(data: &[u8]) -> Result<(), String> {
    let mut cur = Cursor::new(data);
    let scenario = cur.u8() % 22;
    let flags = cur.u8();
    if scenario >= 12 {
        return run_structured_subquery_scenario(scenario, flags, cur.u8());
    }
    let corrupt_sig = (flags & 0x01) != 0;
    let corrupt_ds = (flags & 0x02) != 0;
    let use_opt_out = (flags & 0x04) != 0;
    let preload_cache = (flags & 0x08) != 0;
    let clock_step = cur.u8() % 4;
    let fail_subquery_at = if (flags & 0x10) != 0 {
        Some(usize::from(cur.u8() % 6))
    } else {
        None
    };
    let mismatch_subquery = (flags & 0x20) != 0;
    let nsec3_iters = u16::from(cur.u8() % 12);
    let qclass = if (flags & 0x40) != 0 {
        DnsClass::Any
    } else {
        DnsClass::In
    };

    let h = FuzzHierarchy::new(1_700_000_000);
    let ex = Name::from_ascii("example.com.").unwrap_or_else(|_| Name::root());
    let net = Name::from_ascii("net.").unwrap_or_else(|_| Name::root());
    let www = Name::from_ascii("www.example.com.").unwrap_or_else(|_| Name::root());
    let alias = Name::from_ascii("alias.example.com.").unwrap_or_else(|_| Name::root());
    let target = Name::from_ascii("target.net.").unwrap_or_else(|_| Name::root());
    let unsigned = Name::from_ascii("www.unsigned.com.").unwrap_or_else(|_| Name::root());
    let missing = Name::from_ascii("missing.example.com.").unwrap_or_else(|_| Name::root());
    let old_owner = Name::from_ascii("old.example.com.").unwrap_or_else(|_| Name::root());
    let dname_q = Name::from_ascii("sub.old.example.com.").unwrap_or_else(|_| Name::root());
    let dname_target = Name::from_ascii("sub.net.").unwrap_or_else(|_| Name::root());

    let (qname, qtype, initial) = match scenario {
        0 => {
            // Positive A with signed RRSIG (optional stripped/corrupted sig).
            let a_rr = in_rr(&www, 300, Rdata::A(Ipv4Addr::new(203, 0, 113, 10)));
            let mut answers = vec![a_rr.clone()];
            if !corrupt_sig {
                answers.push(h.sign(&ex, &h.ex_zsk, &www, 300, 3, slice::from_ref(&a_rr)));
            }
            (
                www,
                RecordType::A,
                make_response(
                    &Name::from_ascii("www.example.com.").unwrap_or_else(|_| Name::root()),
                    RecordType::A,
                    qclass,
                    Rcode::NoError,
                    answers,
                    Vec::new(),
                ),
            )
        }
        1 => {
            // Positive AAAA + QTYPE=ANY.
            let aaaa = in_rr(&www, 240, Rdata::Aaaa(Ipv6Addr::LOCALHOST));
            let sig = h.sign(&ex, &h.ex_zsk, &www, 240, 3, slice::from_ref(&aaaa));
            let qt = if (flags & 0x80) != 0 {
                RecordType::Any
            } else {
                RecordType::Aaaa
            };
            (
                www.clone(),
                qt,
                make_response(
                    &www,
                    qt,
                    qclass,
                    Rcode::NoError,
                    vec![aaaa, sig],
                    Vec::new(),
                ),
            )
        }
        2 => {
            // Answer NSEC partitioning (apex / delegation / in-zone).
            let nsec_types = match flags & 0x03 {
                0 => &[RecordType::Soa, RecordType::Ns, RecordType::Nsec][..],
                1 => &[RecordType::Ns, RecordType::Nsec][..],
                _ => &[RecordType::A, RecordType::Nsec][..],
            };
            let nsec = in_rr(
                &www,
                300,
                Rdata::Nsec(NsecRecord::from_types(ex.clone(), nsec_types)),
            );
            let sig = h.sign(&ex, &h.ex_zsk, &www, 300, 3, slice::from_ref(&nsec));
            (
                www.clone(),
                RecordType::Nsec,
                make_response(
                    &www,
                    RecordType::Nsec,
                    qclass,
                    Rcode::NoError,
                    vec![nsec, sig],
                    Vec::new(),
                ),
            )
        }
        3 => {
            // Wildcard expansion with NSEC proof.
            let a_rr = in_rr(&www, 300, Rdata::A(Ipv4Addr::new(198, 51, 100, 5)));
            let a_sig = h.sign(&ex, &h.ex_zsk, &www, 300, 2, slice::from_ref(&a_rr));
            let cover = in_rr(
                &ex,
                300,
                Rdata::Nsec(NsecRecord::from_types(
                    ex.clone(),
                    &[RecordType::Soa, RecordType::Ns],
                )),
            );
            let cover_sig = h.sign(&ex, &h.ex_zsk, &ex, 300, 2, slice::from_ref(&cover));
            let auth = if corrupt_sig {
                Vec::new()
            } else {
                vec![cover, cover_sig]
            };
            (
                www.clone(),
                RecordType::A,
                make_response(
                    &www,
                    RecordType::A,
                    qclass,
                    Rcode::NoError,
                    vec![a_rr, a_sig],
                    auth,
                ),
            )
        }
        4 => {
            // NSEC NXDOMAIN (apex single-name covering zone).
            let nsec = in_rr(
                &ex,
                300,
                Rdata::Nsec(NsecRecord::from_types(
                    ex.clone(),
                    &[RecordType::Soa, RecordType::Ns, RecordType::Nsec],
                )),
            );
            let sig = h.sign(&ex, &h.ex_zsk, &ex, 300, 2, slice::from_ref(&nsec));
            (
                missing.clone(),
                RecordType::A,
                make_response(
                    &missing,
                    RecordType::A,
                    qclass,
                    Rcode::NxDomain,
                    Vec::new(),
                    vec![make_soa(&ex), nsec, sig],
                ),
            )
        }
        5 => {
            // NSEC NODATA.
            let types = if corrupt_sig {
                &[RecordType::A, RecordType::Cname, RecordType::Nsec][..]
            } else {
                &[RecordType::A, RecordType::Nsec][..]
            };
            let nsec = in_rr(
                &www,
                300,
                Rdata::Nsec(NsecRecord::from_types(ex.clone(), types)),
            );
            let sig = h.sign(&ex, &h.ex_zsk, &www, 300, 3, slice::from_ref(&nsec));
            (
                www.clone(),
                RecordType::Aaaa,
                make_response(
                    &www,
                    RecordType::Aaaa,
                    qclass,
                    Rcode::NoError,
                    Vec::new(),
                    vec![make_soa(&ex), nsec, sig],
                ),
            )
        }
        6 => {
            // NSEC3 NXDOMAIN / Opt-Out / iteration cap.
            let mut hb = Nsec3HashBudget {
                max_iterations: 20,
                max_hash_ops: 256,
                used_hash_ops: 0,
            };
            let ex_h = nsec3_hash(&h.crypto, &ex, b"", nsec3_iters, &mut hb).unwrap_or([0; 20]);
            let owner = make_nsec3_owner(&ex, &ex_h).unwrap_or_else(|| ex.clone());
            let nsec3_flags = if use_opt_out { NSEC3_FLAG_OPT_OUT } else { 0 };
            let nsec3 = in_rr(
                &owner,
                300,
                Rdata::Nsec3(make_nsec3_record(
                    NSEC3_HASH_SHA1,
                    nsec3_flags,
                    nsec3_iters,
                    Vec::new(),
                    ex_h.to_vec(),
                    &[RecordType::Soa, RecordType::Ns],
                )),
            );
            let sig = h.sign(
                &ex,
                &h.ex_zsk,
                &owner,
                300,
                owner.dnssec_label_count() as u8,
                slice::from_ref(&nsec3),
            );
            (
                missing.clone(),
                RecordType::A,
                make_response(
                    &missing,
                    RecordType::A,
                    qclass,
                    Rcode::NxDomain,
                    Vec::new(),
                    vec![make_soa(&ex), nsec3, sig],
                ),
            )
        }
        7 => {
            // Cross-zone CNAME -> signed target.net. (or referral / insecure target).
            let dest = if use_opt_out {
                unsigned.clone()
            } else {
                target.clone()
            };
            let cname = in_rr(&alias, 200, Rdata::Cname(dest.clone()));
            let cname_sig = h.sign(&ex, &h.ex_zsk, &alias, 200, 3, slice::from_ref(&cname));
            let mut answers = vec![cname, cname_sig];
            if !corrupt_sig {
                let a_rr = in_rr(&dest, 120, Rdata::A(Ipv4Addr::new(203, 0, 113, 42)));
                answers.push(a_rr.clone());
                if !use_opt_out {
                    answers.push(h.sign(&net, &h.net_zsk, &dest, 120, 2, slice::from_ref(&a_rr)));
                }
            }
            (
                alias.clone(),
                RecordType::A,
                make_response(
                    &alias,
                    RecordType::A,
                    qclass,
                    Rcode::NoError,
                    answers,
                    Vec::new(),
                ),
            )
        }
        8 => {
            // CNAME loop / excessive hops.
            let c1 = in_rr(&alias, 200, Rdata::Cname(www.clone()));
            let c1s = h.sign(&ex, &h.ex_zsk, &alias, 200, 3, slice::from_ref(&c1));
            let c2 = in_rr(&www, 200, Rdata::Cname(alias.clone()));
            let c2s = h.sign(&ex, &h.ex_zsk, &www, 200, 3, slice::from_ref(&c2));
            (
                alias.clone(),
                RecordType::A,
                make_response(
                    &alias,
                    RecordType::A,
                    qclass,
                    Rcode::NoError,
                    vec![c1, c1s, c2, c2s],
                    Vec::new(),
                ),
            )
        }
        9 => {
            // DNAME synthesis (valid or tampered CNAME).
            let dname = in_rr(&old_owner, 300, Rdata::Dname(net.clone()));
            let dname_sig = h.sign(&ex, &h.ex_zsk, &old_owner, 300, 3, slice::from_ref(&dname));
            let synth_dest = if corrupt_sig {
                missing.clone()
            } else {
                dname_target.clone()
            };
            let synth = in_rr(&dname_q, 0, Rdata::Cname(synth_dest));
            let a_rr = in_rr(&dname_target, 180, Rdata::A(Ipv4Addr::new(203, 0, 113, 77)));
            let a_sig = h.sign(
                &net,
                &h.net_zsk,
                &dname_target,
                180,
                2,
                slice::from_ref(&a_rr),
            );
            (
                dname_q.clone(),
                RecordType::A,
                make_response(
                    &dname_q,
                    RecordType::A,
                    qclass,
                    Rcode::NoError,
                    vec![dname, dname_sig, synth, a_rr, a_sig],
                    Vec::new(),
                ),
            )
        }
        10 => {
            // YXDOMAIN DNAME overflow.
            let long_target = Name::from_ascii(&format!(
                "{}.{}.{}.net.",
                "a".repeat(62),
                "b".repeat(62),
                "c".repeat(62)
            ))
            .unwrap_or_else(|_| net.clone());
            let yx_q = Name::from_ascii(&format!(
                "{}.{}.old.example.com.",
                "x".repeat(40),
                "y".repeat(40)
            ))
            .unwrap_or_else(|_| dname_q.clone());
            let dname = in_rr(&old_owner, 300, Rdata::Dname(long_target));
            let dname_sig = h.sign(&ex, &h.ex_zsk, &old_owner, 300, 3, slice::from_ref(&dname));
            (
                yx_q.clone(),
                RecordType::A,
                make_response(
                    &yx_q,
                    RecordType::A,
                    qclass,
                    Rcode::YxDomain,
                    vec![dname, dname_sig],
                    Vec::new(),
                ),
            )
        }
        _ => {
            // Unsigned delegation query.
            let a_rr = in_rr(&unsigned, 300, Rdata::A(Ipv4Addr::new(198, 51, 100, 1)));
            (
                unsigned.clone(),
                RecordType::A,
                make_response(
                    &unsigned,
                    RecordType::A,
                    qclass,
                    Rcode::NoError,
                    vec![a_rr],
                    Vec::new(),
                ),
            )
        }
    };

    let mut snapshot = ZoneTrustSnapshot::empty();
    if preload_cache {
        snapshot.insert(
            Name::root(),
            DnsClass::In,
            ZoneTrust::Secure(ValidatedZoneKeys {
                keys: Arc::from([h.root_ksk.clone(), h.root_zsk.clone()]),
                ttl: 3600,
                sig_remaining_secs: 100_000,
            }),
        );
    }

    let mut limits = ValidationLimits::default();
    limits.nsec3.max_iterations = 8;
    limits.nsec3.max_hash_ops = 128;

    let mut machine = DnssecValidatorMachine::start(
        qname,
        qtype,
        qclass,
        initial,
        h.root_anchors(),
        &snapshot,
        limits,
    );

    let mut now = h.now;
    let mut query_count = 0usize;
    let mut finished = None;
    // Allow up to `DEFAULT_MAX_SUBQUERIES` (32) queries plus terminal steps.
    for _ in 0..40 {
        match machine.step(now, &h.crypto) {
            DnssecAction::Finished(report) => {
                finished = Some(report);
                break;
            }
            DnssecAction::Query { name, rtype } => {
                if fail_subquery_at == Some(query_count) {
                    machine.on_subquery_failed();
                } else {
                    let reply =
                        h.serve_subquery(&name, rtype, corrupt_ds, use_opt_out, nsec3_iters);
                    let resp_rtype = if mismatch_subquery && query_count == 0 {
                        RecordType::Txt
                    } else {
                        rtype
                    };
                    machine.on_response(&name, resp_rtype, &reply, now, &h.crypto);
                }
                query_count += 1;
                now = match clock_step {
                    1 => UnixTime::from_secs(now.seconds().saturating_add(500)),
                    2 => UnixTime::from_secs(now.seconds().saturating_sub(10)),
                    3 => UnixTime::from_secs(now.seconds().saturating_add(200_000)),
                    _ => now,
                };
            }
        }
    }

    let Some(report) = finished else {
        return Err("structured DnssecValidatorMachine failed to terminate in 40 steps".to_owned());
    };
    if qclass == DnsClass::Any
        && report.status
            != SecurityStatus::Bogus(BogusReason::UnsignableQueryClass(qclass.to_u16()))
    {
        return Err(format!(
            "expected UnsignableQueryClass for ANY, got {:?}",
            report.status
        ));
    }
    if qclass == DnsClass::In
        && scenario == 0
        && !corrupt_sig
        && !corrupt_ds
        && clock_step == 0
        && fail_subquery_at.is_none()
        && !mismatch_subquery
        && !matches!(report.status, SecurityStatus::Secure(_))
    {
        return Err(format!(
            "valid positive chain did not validate Secure: {:?}",
            report.status
        ));
    }
    if qclass == DnsClass::In
        && scenario == 8
        && !corrupt_ds
        && fail_subquery_at.is_none()
        && !mismatch_subquery
        && report.status != SecurityStatus::Bogus(BogusReason::InvalidCnameChain)
    {
        return Err(format!(
            "CNAME loop did not fail with InvalidCnameChain: {:?}",
            report.status
        ));
    }
    let _ = InsecureReason::UnsignedDelegation;
    Ok(())
}
