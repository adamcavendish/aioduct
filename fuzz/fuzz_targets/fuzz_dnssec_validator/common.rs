use aioduct::__fuzz::dns_machine::wire::{
    DNSKEY_PROTOCOL_DNSSEC, DnsClass, DnskeyRecord, Header, Message, Name, Nsec3Record, NsecRecord,
    Opcode, Question, Rcode, Rdata, Record, RecordType, RrsigRecord, SoaRecord,
    encode_rrsig_signed_data,
};
use aioduct::__fuzz::dnssec::{
    DNSSEC_ALG_ECDSAP256SHA256, DNSSEC_ALG_ECDSAP384SHA384, DNSSEC_ALG_ED25519,
    DNSSEC_ALG_RSASHA256, DNSSEC_ALG_RSASHA512, DS_DIGEST_SHA1, DS_DIGEST_SHA256, DS_DIGEST_SHA384,
    DnssecCrypto, MockDnssecCrypto, encode_base32hex,
};
use aioduct_fuzz_support::ByteCursor;

pub(crate) type Cursor<'a> = ByteCursor<'a>;

pub(crate) fn pick_name(idx: u8) -> Name {
    let ascii = match idx % 16 {
        0 => ".",
        1 => "com.",
        2 => "example.com.",
        3 => "a.example.com.",
        4 => "b.example.com.",
        5 => "c.d.example.com.",
        6 => "d.example.com.",
        7 => "m.example.com.",
        8 => "sub.example.com.",
        9 => "www.example.com.",
        10 => "z.example.com.",
        11 => "*.example.com.",
        12 => "*.d.example.com.",
        13 => "unsigned.com.",
        14 => "target.net.",
        _ => "outside.org.",
    };
    Name::from_ascii(ascii).unwrap_or_else(|_| Name::root())
}

pub(crate) fn pick_rtype(idx: u8) -> RecordType {
    match idx % 12 {
        0 => RecordType::A,
        1 => RecordType::Aaaa,
        2 => RecordType::Ns,
        3 => RecordType::Cname,
        4 => RecordType::Soa,
        5 => RecordType::Dname,
        6 => RecordType::Ds,
        7 => RecordType::Rrsig,
        8 => RecordType::Nsec,
        9 => RecordType::Dnskey,
        10 => RecordType::Nsec3,
        _ => RecordType::Any,
    }
}

pub(crate) fn pick_bitmap(bits: u16) -> Vec<RecordType> {
    let mut types = Vec::new();
    const ALL: [RecordType; 11] = [
        RecordType::A,
        RecordType::Aaaa,
        RecordType::Ns,
        RecordType::Cname,
        RecordType::Soa,
        RecordType::Dname,
        RecordType::Ds,
        RecordType::Rrsig,
        RecordType::Nsec,
        RecordType::Dnskey,
        RecordType::Txt,
    ];
    for (i, ty) in ALL.into_iter().enumerate() {
        if (bits & (1u16 << i)) != 0 {
            types.push(ty);
        }
    }
    types
}

pub(crate) fn pick_signing_alg(idx: u8) -> u8 {
    match idx % 10 {
        0 => DNSSEC_ALG_RSASHA256,
        1 => DNSSEC_ALG_RSASHA512,
        2 => DNSSEC_ALG_ECDSAP256SHA256,
        3 => DNSSEC_ALG_ECDSAP384SHA384,
        4 => DNSSEC_ALG_ED25519,
        5 => 1,
        6 => 3,
        7 => 5,
        8 => 7,
        _ => 16,
    }
}

pub(crate) fn pick_digest_type(idx: u8) -> u8 {
    match idx % 5 {
        0 => DS_DIGEST_SHA1,
        1 => DS_DIGEST_SHA256,
        2 => DS_DIGEST_SHA384,
        3 => 3,
        _ => 99,
    }
}

pub(crate) fn mock_sign_raw(algorithm: u8, public_key: &[u8], signed_data: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(1 + public_key.len() + signed_data.len());
    buf.push(algorithm);
    buf.extend_from_slice(public_key);
    buf.extend_from_slice(signed_data);
    MockDnssecCrypto::permissive().sha256(&buf).to_vec()
}

pub(crate) fn in_rr(owner: &Name, ttl: u32, rdata: Rdata) -> Record {
    Record {
        name: owner.clone(),
        class: DnsClass::In,
        cache_flush: false,
        raw_ttl: ttl,
        rdata,
    }
}

pub(crate) fn make_dnskey(flags: u16, algorithm: u8, seed: u8) -> DnskeyRecord {
    DnskeyRecord {
        flags,
        protocol: DNSKEY_PROTOCOL_DNSSEC,
        algorithm,
        public_key: vec![seed; 32],
    }
}

pub(crate) struct SignParams<'a> {
    pub(crate) zone: &'a Name,
    pub(crate) key: &'a DnskeyRecord,
    pub(crate) owner: &'a Name,
    pub(crate) orig_ttl: u32,
    pub(crate) rrsig_ttl: u32,
    pub(crate) labels: u8,
    pub(crate) inception: u32,
    pub(crate) expiration: u32,
}

pub(crate) fn sign_rrset(params: SignParams<'_>, rrset: &[Record]) -> Option<Record> {
    let SignParams {
        zone,
        key,
        owner,
        orig_ttl,
        rrsig_ttl,
        labels,
        inception,
        expiration,
    } = params;
    let first = rrset.first()?;
    let mut rrsig = RrsigRecord {
        type_covered: first.rtype(),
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
    let signed_data = encode_rrsig_signed_data(owner, DnsClass::In, &rrsig, &refs).ok()?;
    rrsig.signature = mock_sign_raw(key.algorithm, &key.public_key, &signed_data);
    Some(in_rr(owner, rrsig_ttl, Rdata::Rrsig(rrsig)))
}

pub(crate) fn make_soa(owner: &Name) -> Record {
    in_rr(
        owner,
        300,
        Rdata::Soa(SoaRecord {
            mname: pick_name(3),
            rname: pick_name(4),
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum: 300,
        }),
    )
}

pub(crate) fn make_response(
    qname: &Name,
    qtype: RecordType,
    qclass: DnsClass,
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
            qclass,
            unicast_response: false,
        }],
        answers,
        authorities,
        additionals: Vec::new(),
        edns: None,
    }
}

pub(crate) fn make_nsec3_owner(zone: &Name, digest: &[u8; 20]) -> Option<Name> {
    let label = encode_base32hex(digest);
    zone.prepend_label(label.as_bytes()).ok()
}

pub(crate) fn make_nsec3_record(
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
