//! Multi-runtime real-crypto integration tests for end-to-end DNSSEC
//! validation across `TokioRuntime`, `SmolRuntime`, `CompioRuntime`, and
//! blocking clients (`BlockingTokioClient`, `BlockingSmolClient`,
//! `BlockingCompioClient`).

use std::net::SocketAddr;
#[cfg(feature = "rustls")]
use std::sync::Arc;
#[cfg(feature = "rustls")]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aioduct::dns::{DnsConfig, DnssecPolicy, DnssecTrustAnchor, LookupSource, NameServer};
#[cfg(feature = "rustls")]
use aioduct_test_server::peer_runtime;
#[cfg(feature = "rustls")]
use aioduct_test_server::tls::{crypto_provider, generate_self_signed};
#[cfg(feature = "rustls-aws-lc-rs")]
use aws_lc_rs::{
    digest as backend_digest,
    rand::SystemRandom,
    signature::{self as backend_sig, KeyPair as _},
};
#[cfg(all(feature = "rustls-ring", not(feature = "rustls-aws-lc-rs")))]
use ring::{
    digest as backend_digest,
    rand::SystemRandom,
    signature::{self as backend_sig, KeyPair as _},
};
#[cfg(feature = "rustls")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(feature = "rustls")]
use tokio::net::TcpListener;
#[cfg(feature = "rustls")]
use tokio_rustls::TlsAcceptor;

use super::mock_server::{
    MockDnsServer, MockRecord, MockReply, ParsedQuery, TYPE_A, TYPE_AAAA, TYPE_DNSKEY, TYPE_DS,
    TYPE_HTTPS, TYPE_NSEC, TYPE_RRSIG, TYPE_SOA, encode_alpn_param_value, encode_svc_param_wire,
};

const DNSSEC_ALG_ED25519: u8 = 15;
const DS_DIGEST_SHA256: u8 = 2;
const DNSKEY_FLAGS_KSK: u16 = 257;
const DNSKEY_PROTOCOL: u8 = 3;
const CLASS_IN: u16 = 1;
const TYPE_NS: u16 = 2;

fn encode_canonical_wire_name(name: &str, out: &mut Vec<u8>) {
    let trimmed = name.trim_end_matches('.');
    if !trimmed.is_empty() {
        for label in trimmed.split('.') {
            let lower = label.to_ascii_lowercase();
            out.push(lower.len() as u8);
            out.extend_from_slice(lower.as_bytes());
        }
    }
    out.push(0);
}

fn label_count(name: &str) -> u8 {
    let trimmed = name.trim_end_matches('.');
    if trimmed.is_empty() {
        0
    } else {
        trimmed.split('.').count() as u8
    }
}

fn compute_key_tag(rdata: &[u8]) -> u16 {
    let mut acc: u32 = 0;
    for (idx, &byte) in rdata.iter().enumerate() {
        acc += if idx & 1 == 1 {
            u32::from(byte)
        } else {
            u32::from(byte) << 8
        };
    }
    acc += (acc >> 16) & 0xFFFF;
    (acc & 0xFFFF) as u16
}

fn encode_dnskey_rdata(public_key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + public_key.len());
    out.extend_from_slice(&DNSKEY_FLAGS_KSK.to_be_bytes());
    out.push(DNSKEY_PROTOCOL);
    out.push(DNSSEC_ALG_ED25519);
    out.extend_from_slice(public_key);
    out
}

fn encode_ds_rdata(child_zone: &str, child_dnskey_rdata: &[u8]) -> Vec<u8> {
    let mut digest_input = Vec::new();
    encode_canonical_wire_name(child_zone, &mut digest_input);
    digest_input.extend_from_slice(child_dnskey_rdata);
    let digest = backend_digest::digest(&backend_digest::SHA256, &digest_input);

    let key_tag = compute_key_tag(child_dnskey_rdata);
    let mut out = Vec::with_capacity(4 + 32);
    out.extend_from_slice(&key_tag.to_be_bytes());
    out.push(DNSSEC_ALG_ED25519);
    out.push(DS_DIGEST_SHA256);
    out.extend_from_slice(digest.as_ref());
    out
}

fn encode_nsec_type_bitmap(types: &[u16]) -> Vec<u8> {
    // All test types (NS=2, RRSIG=46, NSEC=47) fit in window block 0.
    let mut bitmap = [0u8; 32];
    let mut max_byte = 0usize;
    for &t in types {
        assert!(t < 256, "test NSEC bitmap helper supports window 0");
        let byte_idx = (t / 8) as usize;
        let bit_idx = 7 - (t % 8);
        bitmap[byte_idx] |= 1 << bit_idx;
        max_byte = max_byte.max(byte_idx + 1);
    }
    let mut out = Vec::with_capacity(2 + max_byte);
    out.push(0); // window 0
    out.push(max_byte as u8);
    out.extend_from_slice(&bitmap[..max_byte]);
    out
}

fn encode_soa_rdata(zone: &str, minimum: u32) -> Vec<u8> {
    let mut rdata = Vec::new();
    encode_canonical_wire_name(&format!("ns1.{zone}"), &mut rdata);
    encode_canonical_wire_name(&format!("hostmaster.{zone}"), &mut rdata);
    rdata.extend_from_slice(&1u32.to_be_bytes());
    rdata.extend_from_slice(&60u32.to_be_bytes());
    rdata.extend_from_slice(&60u32.to_be_bytes());
    rdata.extend_from_slice(&600u32.to_be_bytes());
    rdata.extend_from_slice(&minimum.to_be_bytes());
    rdata
}

fn encode_svcb_rdata(priority: u16, target: &str, params_wire: &[u8]) -> Vec<u8> {
    let mut rdata = Vec::new();
    rdata.extend_from_slice(&priority.to_be_bytes());
    encode_canonical_wire_name(target, &mut rdata);
    rdata.extend_from_slice(params_wire);
    rdata
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SignatureMode {
    Valid,
    Tampered,
}

struct ZoneKey {
    zone: String,
    keypair: backend_sig::Ed25519KeyPair,
    dnskey_rdata: Vec<u8>,
    key_tag: u16,
}

impl ZoneKey {
    fn generate(zone: &str) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = backend_sig::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let keypair = backend_sig::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let dnskey_rdata = encode_dnskey_rdata(keypair.public_key().as_ref());
        let key_tag = compute_key_tag(&dnskey_rdata);
        Self {
            zone: zone.to_owned(),
            keypair,
            dnskey_rdata,
            key_tag,
        }
    }

    fn sign_single_rr(
        &self,
        owner: &str,
        rtype: u16,
        ttl: u32,
        rdata: &[u8],
        window: (u32, u32),
        mode: SignatureMode,
    ) -> MockRecord {
        let (inception, expiration) = window;
        let mut rrsig_prefix = Vec::new();
        rrsig_prefix.extend_from_slice(&rtype.to_be_bytes());
        rrsig_prefix.push(DNSSEC_ALG_ED25519);
        rrsig_prefix.push(label_count(owner));
        rrsig_prefix.extend_from_slice(&ttl.to_be_bytes());
        rrsig_prefix.extend_from_slice(&expiration.to_be_bytes());
        rrsig_prefix.extend_from_slice(&inception.to_be_bytes());
        rrsig_prefix.extend_from_slice(&self.key_tag.to_be_bytes());
        encode_canonical_wire_name(&self.zone, &mut rrsig_prefix);

        let mut signed_data = rrsig_prefix.clone();
        encode_canonical_wire_name(owner, &mut signed_data);
        signed_data.extend_from_slice(&rtype.to_be_bytes());
        signed_data.extend_from_slice(&CLASS_IN.to_be_bytes());
        signed_data.extend_from_slice(&ttl.to_be_bytes());
        signed_data.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        signed_data.extend_from_slice(rdata);

        let mut sig = self.keypair.sign(&signed_data).as_ref().to_vec();
        if mode == SignatureMode::Tampered {
            sig[0] ^= 0xFF;
        }
        let mut rrsig_rdata = rrsig_prefix;
        rrsig_rdata.extend_from_slice(&sig);

        MockRecord::Raw {
            name: owner.to_owned(),
            rtype: TYPE_RRSIG,
            ttl,
            rdata: rrsig_rdata,
        }
    }
}

struct SignedHierarchy {
    root: ZoneKey,
    example: ZoneKey,
    inception: u32,
    expiration: u32,
}

impl SignedHierarchy {
    fn new() -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        Self {
            root: ZoneKey::generate("."),
            example: ZoneKey::generate("example."),
            inception: now.saturating_sub(3600),
            expiration: now.saturating_add(3600),
        }
    }

    fn root_trust_anchor(&self) -> DnssecTrustAnchor {
        let mut digest_input = Vec::new();
        encode_canonical_wire_name(".", &mut digest_input);
        digest_input.extend_from_slice(&self.root.dnskey_rdata);
        let digest = backend_digest::digest(&backend_digest::SHA256, &digest_input);
        DnssecTrustAnchor::from_ds(
            ".",
            self.root.key_tag,
            DNSSEC_ALG_ED25519,
            DS_DIGEST_SHA256,
            digest.as_ref().to_vec(),
        )
        .unwrap()
    }

    fn signed_rr(
        &self,
        signer: &ZoneKey,
        owner: &str,
        rtype: u16,
        ttl: u32,
        rdata: Vec<u8>,
        mode: SignatureMode,
    ) -> Vec<MockRecord> {
        let sig = signer.sign_single_rr(
            owner,
            rtype,
            ttl,
            &rdata,
            (self.inception, self.expiration),
            mode,
        );
        vec![
            MockRecord::Raw {
                name: owner.to_owned(),
                rtype,
                ttl,
                rdata,
            },
            sig,
        ]
    }

    #[cfg(any(feature = "rustls", feature = "blocking"))]
    fn signed_nodata_a_only(&self, owner: &str) -> MockReply {
        let mut nsec_rdata = Vec::new();
        encode_canonical_wire_name("zzzz.example.", &mut nsec_rdata);
        nsec_rdata.extend_from_slice(&encode_nsec_type_bitmap(&[
            TYPE_A, TYPE_RRSIG, TYPE_NSEC, TYPE_HTTPS,
        ]));
        let mut auth = self.signed_rr(
            &self.example,
            "example.",
            TYPE_SOA,
            120,
            encode_soa_rdata("example.", 120),
            SignatureMode::Valid,
        );
        auth.extend(self.signed_rr(
            &self.example,
            owner,
            TYPE_NSEC,
            120,
            nsec_rdata,
            SignatureMode::Valid,
        ));
        MockReply::noerror(Vec::new()).with_authorities(auth)
    }

    #[cfg(feature = "doh3")]
    fn signed_nxdomain_with_soa(&self, soa_ttl: u32, soa_minimum: u32) -> MockReply {
        // Signed NSEC spanning `example.` -> `zzzz.example.` proves both
        // nonexistent `missing.example.` and nonexistent wildcard `*.example.`
        // (RFC 4035 §3.1.3.2).
        let mut nsec_rdata = Vec::new();
        encode_canonical_wire_name("zzzz.example.", &mut nsec_rdata);
        nsec_rdata.extend_from_slice(&encode_nsec_type_bitmap(&[
            TYPE_NS, TYPE_SOA, TYPE_RRSIG, TYPE_NSEC,
        ]));
        let mut auth = self.signed_rr(
            &self.example,
            "example.",
            TYPE_SOA,
            soa_ttl,
            encode_soa_rdata("example.", soa_minimum),
            SignatureMode::Valid,
        );
        auth.extend(self.signed_rr(
            &self.example,
            "example.",
            TYPE_NSEC,
            soa_ttl,
            nsec_rdata,
            SignatureMode::Valid,
        ));
        MockReply::nxdomain_with_soa("example.", soa_minimum).with_authorities(auth)
    }

    fn answer_chain(&self, q: &ParsedQuery) -> Option<MockReply> {
        match (q.qname_lower.as_str(), q.qtype) {
            (".", TYPE_DNSKEY) => Some(MockReply::noerror(self.signed_rr(
                &self.root,
                ".",
                TYPE_DNSKEY,
                300,
                self.root.dnskey_rdata.clone(),
                SignatureMode::Valid,
            ))),
            ("example.", TYPE_DS) => {
                let ds = encode_ds_rdata("example.", &self.example.dnskey_rdata);
                Some(MockReply::noerror(self.signed_rr(
                    &self.root,
                    "example.",
                    TYPE_DS,
                    300,
                    ds,
                    SignatureMode::Valid,
                )))
            }
            ("example.", TYPE_DNSKEY) => Some(MockReply::noerror(self.signed_rr(
                &self.example,
                "example.",
                TYPE_DNSKEY,
                300,
                self.example.dnskey_rdata.clone(),
                SignatureMode::Valid,
            ))),
            ("unsigned.example.", TYPE_DS) => {
                let mut nsec_rdata = Vec::new();
                encode_canonical_wire_name("www.example.", &mut nsec_rdata);
                nsec_rdata
                    .extend_from_slice(&encode_nsec_type_bitmap(&[TYPE_NS, TYPE_RRSIG, TYPE_NSEC]));
                let mut auth = self.signed_rr(
                    &self.example,
                    "example.",
                    TYPE_SOA,
                    120,
                    encode_soa_rdata("example.", 120),
                    SignatureMode::Valid,
                );
                auth.extend(self.signed_rr(
                    &self.example,
                    "unsigned.example.",
                    TYPE_NSEC,
                    120,
                    nsec_rdata,
                    SignatureMode::Valid,
                ));
                Some(MockReply::noerror(Vec::new()).with_authorities(auth))
            }
            (fqdn, TYPE_DS) if fqdn.ends_with(".example.") => {
                // Signed NSEC at an in-zone leaf (NO NS, NO DS) proves the name
                // is NOT a delegated child zone (RFC 4035 §5.2 InZone).
                let mut nsec_rdata = Vec::new();
                encode_canonical_wire_name("zzzz.example.", &mut nsec_rdata);
                nsec_rdata.extend_from_slice(&encode_nsec_type_bitmap(&[
                    TYPE_A, TYPE_AAAA, TYPE_RRSIG, TYPE_NSEC, TYPE_HTTPS,
                ]));
                let mut auth = self.signed_rr(
                    &self.example,
                    "example.",
                    TYPE_SOA,
                    120,
                    encode_soa_rdata("example.", 120),
                    SignatureMode::Valid,
                );
                auth.extend(self.signed_rr(
                    &self.example,
                    fqdn,
                    TYPE_NSEC,
                    120,
                    nsec_rdata,
                    SignatureMode::Valid,
                ));
                Some(MockReply::noerror(Vec::new()).with_authorities(auth))
            }
            _ => None,
        }
    }
}

fn dnssec_config(
    servers: impl IntoIterator<Item = SocketAddr>,
    anchor: DnssecTrustAnchor,
) -> DnsConfig {
    DnsConfig::from_name_servers(
        servers
            .into_iter()
            .map(|addr| NameServer::udp(addr).unwrap()),
    )
    .with_lookup_order([LookupSource::Dns])
    .with_timeout(Duration::from_secs(2))
    .with_attempts(1)
    .with_dnssec(DnssecPolicy::Validate)
    .with_dnssec_trust_anchors([anchor])
}

#[cfg(feature = "rustls")]
struct OneShotHttpsServer {
    addr: SocketAddr,
    cert_der: rustls::pki_types::CertificateDer<'static>,
    accepted: Arc<AtomicUsize>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
}

#[cfg(feature = "rustls")]
impl OneShotHttpsServer {
    fn spawn(domains: &[&str]) -> Self {
        let cert = generate_self_signed(domains);
        let cert_der = cert.cert_der.clone();
        let mut server_cfg = rustls::ServerConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert_der], cert.key_der)
            .unwrap();
        server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_bg = Arc::clone(&accepted);
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel();

        let addr = peer_runtime().block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = &mut stop_rx => break,
                        res = listener.accept() => {
                            let Ok((tcp, _)) = res else { break };
                            let _ = tcp.set_nodelay(true);
                            accepted_bg.fetch_add(1, Ordering::SeqCst);
                            let acc = acceptor.clone();
                            tokio::spawn(async move {
                                let Ok(mut tls) = acc.accept(tcp).await else { return };
                                let mut buf = [0u8; 2048];
                                let _ = tls.read(&mut buf).await;
                                let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\ndnssec-ok";
                                let _ = tls.write_all(resp).await;
                                let _ = tls.shutdown().await;
                            });
                        }
                    }
                }
            });
            addr
        });

        Self {
            addr,
            cert_der,
            accepted,
            stop: Some(stop_tx),
        }
    }
}

#[cfg(feature = "rustls")]
impl Drop for OneShotHttpsServer {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}

macro_rules! dnssec_contract_suite {
    ($name:ident, $runtime:ident, $client:ident) => {
        mod $name {
            mod dnssec {
                use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
                use std::sync::Arc;
                use std::time::Duration;

                use aioduct::dns::{DnsError, DnsResolver, DnssecValidationKind};
                use aioduct::runtime::$runtime;
                use aioduct::{
                    AddressFamily, EndpointOutcome, EndpointQuery, EndpointSelection, Resolve,
                    ResolveRequest, RuntimeCompletion, ServiceBindingQuery,
                };
                use futures_util::StreamExt;

                use super::super::super::{
                    MockDnsServer, MockRecord, MockReply, SignatureMode, SignedHierarchy, TYPE_A,
                    TYPE_AAAA, TYPE_DNSKEY, TYPE_DS, TYPE_HTTPS, dnssec_config,
                    encode_alpn_param_value, encode_svc_param_wire, encode_svcb_rdata,
                };

                #[test]
                fn resolve_endpoints_service_binding_and_warm_zone_trust_cache() {
                    let hierarchy = Arc::new(SignedHierarchy::new());
                    let h = Arc::clone(&hierarchy);
                    let server = MockDnsServer::spawn(move |q| {
                        if let Some(reply) = h.answer_chain(q) {
                            return reply;
                        }
                        match (q.qname_lower.as_str(), q.qtype) {
                            ("www.example.", TYPE_A) => MockReply::noerror(h.signed_rr(
                                &h.example,
                                "www.example.",
                                TYPE_A,
                                120,
                                Ipv4Addr::new(192, 0, 2, 10).octets().to_vec(),
                                SignatureMode::Valid,
                            )),
                            ("www.example.", TYPE_AAAA) => MockReply::noerror(
                                h.signed_rr(
                                    &h.example,
                                    "www.example.",
                                    TYPE_AAAA,
                                    120,
                                    "2001:db8::10"
                                        .parse::<Ipv6Addr>()
                                        .unwrap()
                                        .octets()
                                        .to_vec(),
                                    SignatureMode::Valid,
                                ),
                            ),
                            ("api.example.", TYPE_A) => MockReply::noerror(h.signed_rr(
                                &h.example,
                                "api.example.",
                                TYPE_A,
                                120,
                                Ipv4Addr::new(192, 0, 2, 11).octets().to_vec(),
                                SignatureMode::Valid,
                            )),
                            ("www.example.", TYPE_HTTPS) => {
                                let mut params = Vec::new();
                                let alpn = encode_alpn_param_value(&[b"h2"]);
                                encode_svc_param_wire(1, &alpn, &mut params);
                                let rdata = encode_svcb_rdata(1, ".", &params);
                                MockReply::noerror(h.signed_rr(
                                    &h.example,
                                    "www.example.",
                                    TYPE_HTTPS,
                                    120,
                                    rdata,
                                    SignatureMode::Valid,
                                ))
                            }
                            _ => MockReply::nxdomain_with_soa("example.", 30),
                        }
                    });

                    let resolver = DnsResolver::from_config(
                        dnssec_config([server.addr()], hierarchy.root_trust_anchor())
                            .with_trust_ad(false),
                    );

                    $runtime::block_on(async {
                        // 1. Cold resolve of `www.example.` validates real Ed25519 chain.
                        let addrs = resolver
                            .resolve(
                                ResolveRequest::new("www.example.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(addrs, vec!["192.0.2.10:443".parse::<SocketAddr>().unwrap()]);

                        let after_cold = server.queries();
                        assert!(
                            after_cold.iter().all(|q| q.dnssec_ok && q.cd && !q.ad),
                            "every DNSSEC query must send DO=1, CD=1, AD=0: {after_cold:?}"
                        );
                        let cold_dnssec_queries = after_cold
                            .iter()
                            .filter(|q| matches!(q.qtype, TYPE_DNSKEY | TYPE_DS))
                            .count();
                        assert_eq!(
                            cold_dnssec_queries, 3,
                            "cold 2-level walk needs 3 DS/DNSKEY queries"
                        );

                        // 2. Sibling `api.example.` reuses cached zone trust (0 new DS/DNSKEY queries).
                        let api_addrs = resolver
                            .resolve(
                                ResolveRequest::new("api.example.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(
                            api_addrs,
                            vec!["192.0.2.11:443".parse::<SocketAddr>().unwrap()]
                        );
                        let after_warm_dnssec = server
                            .queries()
                            .iter()
                            .filter(|q| matches!(q.qtype, TYPE_DNSKEY | TYPE_DS))
                            .count();
                        assert_eq!(
                            after_warm_dnssec, cold_dnssec_queries,
                            "warm zone-trust cache must skip DS/DNSKEY sub-queries"
                        );

                        // 3. `resolve_endpoints` streams verified A + AAAA families.
                        let mut stream = resolver
                            .resolve_endpoints(EndpointQuery {
                                host: "www.example.".to_owned(),
                                port: 8443,
                                address_family: AddressFamily::Any,
                                selection: EndpointSelection::Initial,
                                timeout: Some(Duration::from_secs(5)),
                            })
                            .drive::<$runtime>();
                        let mut got = Vec::new();
                        while let Some(ans) = stream.next().await {
                            if let EndpointOutcome::Addresses(list) = ans.unwrap().outcome {
                                got.extend(list);
                            }
                        }
                        assert!(got.contains(&"192.0.2.10:8443".parse().unwrap()));
                        assert!(got.contains(&"[2001:db8::10]:8443".parse().unwrap()));

                        // 4. `resolve_service_binding` over plain UDP marks `authenticated_data=true`.
                        let sb = resolver
                            .resolve_service_binding(ServiceBindingQuery::https(
                                "www.example.",
                                443,
                            ))
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert!(
                            sb.authenticated_data,
                            "DNSSEC-Secure HTTPS over UDP must set authenticated_data=true"
                        );
                        assert_eq!(sb.endpoints.len(), 1);
                    })
                    .unwrap();
                }

                #[test]
                fn bogus_fail_closed_multi_server_failover_and_insecure_delegation() {
                    let hierarchy = Arc::new(SignedHierarchy::new());

                    // Server 1: returns tampered RRSIG for `bogus.example.` and `failover.example.`.
                    let h1 = Arc::clone(&hierarchy);
                    let bogus_srv = MockDnsServer::spawn(move |q| {
                        if let Some(reply) = h1.answer_chain(q) {
                            return reply;
                        }
                        match (q.qname_lower.as_str(), q.qtype) {
                            ("bogus.example." | "failover.example.", TYPE_A) => {
                                MockReply::noerror(h1.signed_rr(
                                    &h1.example,
                                    &q.qname_lower,
                                    TYPE_A,
                                    60,
                                    Ipv4Addr::new(203, 0, 113, 66).octets().to_vec(),
                                    SignatureMode::Tampered,
                                ))
                            }
                            ("bogus.example.", TYPE_HTTPS) => {
                                let rdata = encode_svcb_rdata(1, ".", &[]);
                                MockReply::noerror(h1.signed_rr(
                                    &h1.example,
                                    "bogus.example.",
                                    TYPE_HTTPS,
                                    60,
                                    rdata,
                                    SignatureMode::Tampered,
                                ))
                            }
                            ("svc.unsigned.example.", TYPE_HTTPS) => {
                                // Unsigned delegation with upstream lying AD=1.
                                let rdata = encode_svcb_rdata(1, ".", &[]);
                                MockReply::noerror(vec![MockRecord::Raw {
                                    name: "svc.unsigned.example.".to_owned(),
                                    rtype: TYPE_HTTPS,
                                    ttl: 60,
                                    rdata,
                                }])
                                .with_ad(true)
                            }
                            _ => MockReply::nxdomain_with_soa("example.", 30),
                        }
                    });

                    // Server 2: valid signed response for `failover.example.`.
                    let h2 = Arc::clone(&hierarchy);
                    let good_srv = MockDnsServer::spawn(move |q| {
                        if let Some(reply) = h2.answer_chain(q) {
                            return reply;
                        }
                        match (q.qname_lower.as_str(), q.qtype) {
                            ("failover.example.", TYPE_A) => MockReply::noerror(h2.signed_rr(
                                &h2.example,
                                "failover.example.",
                                TYPE_A,
                                60,
                                Ipv4Addr::new(192, 0, 2, 88).octets().to_vec(),
                                SignatureMode::Valid,
                            )),
                            _ => MockReply::nxdomain_with_soa("example.", 30),
                        }
                    });

                    $runtime::block_on(async {
                        // 1. Single bogus server fails closed on resolve & service_binding.
                        let single = DnsResolver::from_config(
                            dnssec_config([bogus_srv.addr()], hierarchy.root_trust_anchor())
                                .with_trust_ad(true),
                        );
                        let err = single
                            .resolve(
                                ResolveRequest::new("bogus.example.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap_err();
                        assert_eq!(
                            err.dns().and_then(DnsError::dnssec_validation_kind),
                            Some(DnssecValidationKind::SignatureVerificationFailed)
                        );
                        let sb_err = single
                            .resolve_service_binding(ServiceBindingQuery::https(
                                "bogus.example.",
                                443,
                            ))
                            .drive::<$runtime>()
                            .await
                            .unwrap_err();
                        assert_eq!(
                            sb_err.dns().and_then(DnsError::dnssec_validation_kind),
                            Some(DnssecValidationKind::SignatureVerificationFailed)
                        );

                        // 2. Provably Insecure unsigned delegation succeeds with `authenticated_data=false`
                        //    despite `trust_ad=true` and upstream setting `AD=1`.
                        let ins_sb = single
                            .resolve_service_binding(ServiceBindingQuery::https(
                                "svc.unsigned.example.",
                                443,
                            ))
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(ins_sb.endpoints.len(), 1);
                        assert!(
                            !ins_sb.authenticated_data,
                            "local Insecure verdict must override upstream AD=1"
                        );

                        // 3. Multi-server failover: bogus server 1 -> valid server 2 succeeds Secure!
                        let failover = DnsResolver::from_config(dnssec_config(
                            [bogus_srv.addr(), good_srv.addr()],
                            hierarchy.root_trust_anchor(),
                        ));
                        let addrs = failover
                            .resolve(
                                ResolveRequest::new("failover.example.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(addrs, vec!["192.0.2.88:443".parse::<SocketAddr>().unwrap()]);
                    })
                    .unwrap();
                }
            }

            #[cfg(feature = "rustls")]
            mod dnssec_tls {
                use std::net::Ipv4Addr;
                use std::sync::Arc;
                use std::sync::atomic::Ordering;

                use aioduct::dns::{DnsError, DnssecValidationKind};
                use aioduct::runtime::$runtime;
                use aioduct::tls::Certificate;
                use aioduct::{RuntimeCompletion, $client as Client};
                use http::StatusCode;

                use super::super::super::{
                    MockDnsServer, MockReply, OneShotHttpsServer, SignatureMode, SignedHierarchy,
                    TYPE_A, TYPE_AAAA, TYPE_HTTPS, dnssec_config, encode_alpn_param_value,
                    encode_svc_param_wire, encode_svcb_rdata,
                };

                #[test]
                fn https_engine_fails_closed_on_bogus_and_connects_on_secure() {
                    let origin = OneShotHttpsServer::spawn(&[
                        "secure.example",
                        "bogus.example",
                        "servfail.example",
                    ]);
                    let port = origin.addr.port();
                    let hierarchy = Arc::new(SignedHierarchy::new());
                    let h = Arc::clone(&hierarchy);
                    let bogus_https_qname = format!("_{port}._https.bogus.example.");
                    let secure_https_qname = format!("_{port}._https.secure.example.");
                    let servfail_https_qname = format!("_{port}._https.servfail.example.");

                    let dns = MockDnsServer::spawn(move |q| {
                        if let Some(reply) = h.answer_chain(q) {
                            return reply;
                        }
                        if q.qname_lower == servfail_https_qname && q.qtype == TYPE_HTTPS {
                            // RFC 9460 §3.1: SERVFAIL on a protected DNSSEC route
                            // must fail closed rather than falling back to A/AAAA.
                            return MockReply::error(2);
                        }
                        if q.qname_lower == bogus_https_qname && q.qtype == TYPE_HTTPS {
                            let rdata = encode_svcb_rdata(1, ".", &[]);
                            return MockReply::noerror(h.signed_rr(
                                &h.example,
                                &bogus_https_qname,
                                TYPE_HTTPS,
                                60,
                                rdata,
                                SignatureMode::Tampered,
                            ));
                        }
                        if q.qname_lower == secure_https_qname && q.qtype == TYPE_HTTPS {
                            let mut params = Vec::new();
                            let alpn = encode_alpn_param_value(&[b"http/1.1"]);
                            encode_svc_param_wire(1, &alpn, &mut params);
                            let rdata = encode_svcb_rdata(1, "secure.example.", &params);
                            return MockReply::noerror(h.signed_rr(
                                &h.example,
                                &secure_https_qname,
                                TYPE_HTTPS,
                                60,
                                rdata,
                                SignatureMode::Valid,
                            ));
                        }
                        if matches!(
                            q.qname_lower.as_str(),
                            "secure.example." | "bogus.example." | "servfail.example."
                        ) && q.qtype == TYPE_A
                        {
                            return MockReply::noerror(h.signed_rr(
                                &h.example,
                                &q.qname_lower,
                                TYPE_A,
                                60,
                                Ipv4Addr::LOCALHOST.octets().to_vec(),
                                SignatureMode::Valid,
                            ));
                        }
                        if matches!(
                            q.qname_lower.as_str(),
                            "secure.example." | "bogus.example." | "servfail.example."
                        ) && q.qtype == TYPE_AAAA
                        {
                            return h.signed_nodata_a_only(&q.qname_lower);
                        }
                        MockReply::nxdomain_with_soa("example.", 30)
                    });

                    let client = Client::builder()
                        .dns(dnssec_config([dns.addr()], hierarchy.root_trust_anchor()))
                        .add_root_certificates(&[Certificate::from_der(origin.cert_der.to_vec())])
                        .build()
                        .unwrap();

                    $runtime::block_on(async {
                        // 1. Bogus HTTPS record fails closed with zero origin TCP connections!
                        let bogus_err = client
                            .get(&format!("https://bogus.example:{port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();
                        assert_eq!(
                            bogus_err.dns().and_then(DnsError::dnssec_validation_kind),
                            Some(DnssecValidationKind::SignatureVerificationFailed),
                            "expected DNSSEC fail-closed error, got {bogus_err:?}"
                        );
                        assert_eq!(
                            origin.accepted.load(Ordering::SeqCst),
                            0,
                            "Bogus HTTPS record must abort before connecting to origin"
                        );

                        // 2. UDP SERVFAIL on HTTPS under `DnssecPolicy::Validate` latches
                        //    `protected_dns` per RFC 9460 §3.1 and fails closed with zero
                        //    origin TCP connections (no silent fallback to A/AAAA).
                        let servfail_err = client
                            .get(&format!("https://servfail.example:{port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap_err();
                        assert!(
                            matches!(
                                servfail_err.dns(),
                                Some(DnsError::AllServersFailed { last_failure, .. })
                                    if matches!(**last_failure, DnsError::ServerRcode { rcode: 2 })
                            ),
                            "expected RFC 9460 §3.1 fail-closed SERVFAIL, got {servfail_err:?}"
                        );
                        assert_eq!(
                            origin.accepted.load(Ordering::SeqCst),
                            0,
                            "protected DNSSEC route must not fall back to A/AAAA after HTTPS SERVFAIL"
                        );

                        // 3. Valid signed HTTPS + A records connect and return 200 OK.
                        let resp = client
                            .get(&format!("https://secure.example:{port}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().await.unwrap(), "dnssec-ok");
                        assert_eq!(origin.accepted.load(Ordering::SeqCst), 1);
                    })
                    .unwrap();
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    dnssec_contract_suite!(tokio, TokioRuntime, TokioClient);
    #[cfg(feature = "smol")]
    dnssec_contract_suite!(smol, SmolRuntime, SmolClient);
    #[cfg(feature = "compio")]
    dnssec_contract_suite!(compio, CompioRuntime, CompioClient);
}

#[cfg(feature = "blocking")]
mod blocking_dnssec {
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    use aioduct::dns::{DnsError, DnssecValidationKind};
    use aioduct_test_server::h1::{H1Server, hello};
    use http::StatusCode;

    use super::{
        MockDnsServer, MockReply, SignatureMode, SignedHierarchy, TYPE_A, TYPE_AAAA, dnssec_config,
    };

    macro_rules! blocking_dnssec_test {
        ($fn_name:ident, $async_client:ident, $blocking_client:ident) => {
            #[test]
            fn $fn_name() {
                let origin = H1Server::spawn(hello);
                let port = origin.addr.port();
                let hierarchy = Arc::new(SignedHierarchy::new());
                let h = Arc::clone(&hierarchy);
                let dns = MockDnsServer::spawn(move |q| {
                    if let Some(reply) = h.answer_chain(q) {
                        return reply;
                    }
                    match (q.qname_lower.as_str(), q.qtype) {
                        ("good.example.", TYPE_A) => MockReply::noerror(h.signed_rr(
                            &h.example,
                            "good.example.",
                            TYPE_A,
                            60,
                            Ipv4Addr::LOCALHOST.octets().to_vec(),
                            SignatureMode::Valid,
                        )),
                        ("bad.example.", TYPE_A) => MockReply::noerror(h.signed_rr(
                            &h.example,
                            "bad.example.",
                            TYPE_A,
                            60,
                            Ipv4Addr::LOCALHOST.octets().to_vec(),
                            SignatureMode::Tampered,
                        )),
                        ("good.example." | "bad.example.", TYPE_AAAA) => {
                            h.signed_nodata_a_only(&q.qname_lower)
                        }
                        _ => MockReply::nxdomain_with_soa("example.", 30),
                    }
                });

                let client = aioduct::$blocking_client::new(
                    aioduct::$async_client::builder()
                        .dns(dnssec_config([dns.addr()], hierarchy.root_trust_anchor()))
                        .build()
                        .unwrap(),
                )
                .unwrap();

                let bad_err = client
                    .get(&format!("http://bad.example:{port}/"))
                    .unwrap()
                    .send()
                    .unwrap_err();
                assert_eq!(
                    bad_err.dns().and_then(DnsError::dnssec_validation_kind),
                    Some(DnssecValidationKind::SignatureVerificationFailed)
                );

                let resp = client
                    .get(&format!("http://good.example:{port}/"))
                    .unwrap()
                    .send()
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
            }
        };
    }

    mod contract {
        #[cfg(feature = "tokio")]
        mod tokio {
            mod blocking {
                use super::super::super::*;
                blocking_dnssec_test!(
                    client_enforces_dnssec_validation,
                    TokioClient,
                    BlockingTokioClient
                );
            }
        }

        #[cfg(feature = "smol")]
        mod smol {
            mod blocking {
                use super::super::super::*;
                blocking_dnssec_test!(
                    client_enforces_dnssec_validation,
                    SmolClient,
                    BlockingSmolClient
                );
            }
        }

        #[cfg(feature = "compio")]
        mod compio {
            mod blocking {
                use super::super::super::*;
                blocking_dnssec_test!(
                    client_enforces_dnssec_validation,
                    CompioClient,
                    BlockingCompioClient
                );
            }
        }
    }
}

#[cfg(feature = "doq")]
mod doq_dnssec {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::Duration;

    use aioduct::dns::{
        DnsConfig, DnsError, DnsResolver, DnssecPolicy, DnssecValidationKind, LookupSource,
        NameServer,
    };
    use aioduct::{AddressFamily, Resolve, ResolveRequest, RuntimeCompletion};

    use super::super::mock_tls_server::{DoqAlpnMode, MockDoqReply, MockDoqServer};
    use super::{MockReply, SignatureMode, SignedHierarchy, TYPE_A};

    macro_rules! doq_dnssec_test {
        ($fn_name:ident, $runtime:ident) => {
            #[test]
            fn $fn_name() {
                let hierarchy = Arc::new(SignedHierarchy::new());
                let h = Arc::clone(&hierarchy);
                let doq = MockDoqServer::spawn(&["dnssec.doq.test"], DoqAlpnMode::Doq, move |e| {
                    if let Some(reply) = h.answer_chain(&e.query) {
                        return MockDoqReply::ok(reply);
                    }
                    match (e.query.qname_lower.as_str(), e.query.qtype) {
                        ("secure.example.", TYPE_A) => {
                            MockDoqReply::ok(MockReply::noerror(h.signed_rr(
                                &h.example,
                                "secure.example.",
                                TYPE_A,
                                60,
                                Ipv4Addr::new(192, 0, 2, 77).octets().to_vec(),
                                SignatureMode::Valid,
                            )))
                        }
                        ("bogus.example.", TYPE_A) => {
                            MockDoqReply::ok(MockReply::noerror(h.signed_rr(
                                &h.example,
                                "bogus.example.",
                                TYPE_A,
                                60,
                                Ipv4Addr::new(192, 0, 2, 78).octets().to_vec(),
                                SignatureMode::Tampered,
                            )))
                        }
                        _ => MockDoqReply::ok(MockReply::nxdomain_with_soa("example.", 30)),
                    }
                });

                let cfg =
                    DnsConfig::from_name_servers([
                        NameServer::doq(doq.addr(), "dnssec.doq.test").unwrap()
                    ])
                    .with_lookup_order([LookupSource::Dns])
                    .with_timeout(Duration::from_secs(3))
                    .with_attempts(1)
                    .with_cache_max_entries(0)
                    .with_dnssec(DnssecPolicy::Validate)
                    .with_dnssec_trust_anchors([hierarchy.root_trust_anchor()]);
                let resolver = DnsResolver::builder()
                    .config(cfg)
                    .tls(doq.trusted_connector())
                    .build()
                    .unwrap();

                aioduct::runtime::$runtime::block_on(async {
                    let good = resolver
                        .resolve(
                            ResolveRequest::new("secure.example.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<aioduct::runtime::$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(good, vec!["192.0.2.77:443".parse::<SocketAddr>().unwrap()]);

                    let bad = resolver
                        .resolve(
                            ResolveRequest::new("bogus.example.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<aioduct::runtime::$runtime>()
                        .await
                        .unwrap_err();
                    assert_eq!(
                        bad.dns().and_then(DnsError::dnssec_validation_kind),
                        Some(DnssecValidationKind::SignatureVerificationFailed)
                    );
                })
                .unwrap();

                // Verify DNSSEC DO=1/CD=1 + EDNS(0) 128-byte DoQ padding composed cleanly!
                let queries = doq.queries();
                assert!(!queries.is_empty());
                assert_eq!(doq.accepted_connections(), 1);
                for q in &queries {
                    assert!(q.query.dnssec_ok);
                    assert!(q.query.cd);
                    assert!(q.query.has_edns_padding);
                    assert_eq!(q.query.raw_wire_len % 128, 0);
                }
            }
        };
    }

    mod contract {
        #[cfg(feature = "tokio")]
        mod tokio {
            mod doq {
                use super::super::super::*;
                doq_dnssec_test!(validation, TokioRuntime);
            }
        }

        #[cfg(feature = "smol")]
        mod smol {
            mod doq {
                use super::super::super::*;
                doq_dnssec_test!(validation, SmolRuntime);
            }
        }

        #[cfg(feature = "compio")]
        mod compio {
            mod doq {
                use super::super::super::*;
                doq_dnssec_test!(validation, CompioRuntime);
            }
        }
    }
}

#[cfg(feature = "doh3")]
mod doh3_dnssec {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::Duration;

    use aioduct::dns::{
        DnsConfig, DnsError, DnsResolver, DnssecPolicy, DnssecValidationKind, LookupSource,
        NameServer,
    };
    use aioduct::{
        AddressFamily, EndpointOutcome, EndpointQuery, EndpointSelection, Resolve, ResolveRequest,
        RuntimeCompletion,
    };
    use futures_util::StreamExt;

    use super::super::mock_tls_server::{Doh3AlpnMode, MockDoh3Reply, MockDoh3Server};
    use super::{MockReply, SignatureMode, SignedHierarchy, TYPE_A};

    macro_rules! doh3_dnssec_test {
        ($fn_name:ident, $runtime:ident) => {
            #[test]
            fn $fn_name() {
                let hierarchy = Arc::new(SignedHierarchy::new());
                let h = Arc::clone(&hierarchy);
                let doh3 =
                    MockDoh3Server::spawn(&["dnssec.doh3.test"], Doh3AlpnMode::H3, move |req| {
                        if let Some(reply) = h.answer_chain(&req.query) {
                            return MockDoh3Reply::ok(reply).with_age("15");
                        }
                        match (req.query.qname_lower.as_str(), req.query.qtype) {
                            ("secure.example.", TYPE_A) => {
                                MockDoh3Reply::ok(MockReply::noerror(h.signed_rr(
                                    &h.example,
                                    "secure.example.",
                                    TYPE_A,
                                    60,
                                    Ipv4Addr::new(192, 0, 2, 177).octets().to_vec(),
                                    SignatureMode::Valid,
                                )))
                                .with_age("15")
                            }
                            ("bogus.example.", TYPE_A) => {
                                MockDoh3Reply::ok(MockReply::noerror(h.signed_rr(
                                    &h.example,
                                    "bogus.example.",
                                    TYPE_A,
                                    60,
                                    Ipv4Addr::new(192, 0, 2, 178).octets().to_vec(),
                                    SignatureMode::Tampered,
                                )))
                            }
                            ("missing.example.", TYPE_A) => {
                                MockDoh3Reply::ok(h.signed_nxdomain_with_soa(120, 60))
                                    .with_age("15")
                            }
                            _ => MockDoh3Reply::ok(MockReply::nxdomain_with_soa("example.", 30)),
                        }
                    });

                let cfg = DnsConfig::from_name_servers([NameServer::doh3(
                    doh3.addr(),
                    "https://dnssec.doh3.test/dns-query",
                )
                .unwrap()])
                .with_lookup_order([LookupSource::Dns])
                .with_timeout(Duration::from_secs(3))
                .with_attempts(1)
                .with_cache_max_entries(0)
                .with_dnssec(DnssecPolicy::Validate)
                .with_dnssec_trust_anchors([hierarchy.root_trust_anchor()]);
                let resolver = DnsResolver::builder()
                    .config(cfg)
                    .tls(doh3.trusted_connector())
                    .build()
                    .unwrap();

                aioduct::runtime::$runtime::block_on(async {
                    // 1. Positive signed A with TTL=60 and HTTP Age=15 validates
                    //    cryptographically first, then deducts Age (~45s remaining).
                    let mut pos_stream = resolver
                        .resolve_endpoints(EndpointQuery {
                            host: "secure.example.".to_owned(),
                            port: 443,
                            address_family: AddressFamily::Ipv4Only,
                            selection: EndpointSelection::Initial,
                            timeout: Some(Duration::from_secs(5)),
                        })
                        .drive::<aioduct::runtime::$runtime>();
                    let pos_update = pos_stream.next().await.unwrap().unwrap();
                    assert_eq!(
                        pos_update.outcome,
                        EndpointOutcome::Addresses(vec![
                            "192.0.2.177:443".parse::<SocketAddr>().unwrap()
                        ])
                    );
                    let pos_ttl = pos_update
                        .ttl
                        .expect("positive DNSSEC DoH3 answer must carry TTL");
                    assert!(
                        pos_ttl >= Duration::from_secs(43) && pos_ttl <= Duration::from_secs(47),
                        "expected ~45s remaining TTL after Age=15 deduction, got {pos_ttl:?}"
                    );

                    // 2. Signed NXDOMAIN with SOA MINIMUM=60 and HTTP Age=15 validates
                    //    NSEC proof first, then deducts Age (~45s remaining).
                    let mut nx_stream = resolver
                        .resolve_endpoints(EndpointQuery {
                            host: "missing.example.".to_owned(),
                            port: 443,
                            address_family: AddressFamily::Ipv4Only,
                            selection: EndpointSelection::Initial,
                            timeout: Some(Duration::from_secs(5)),
                        })
                        .drive::<aioduct::runtime::$runtime>();
                    let nx_update = nx_stream.next().await.unwrap().unwrap();
                    assert_eq!(nx_update.outcome, EndpointOutcome::NxDomain);
                    let nx_ttl = nx_update
                        .ttl
                        .expect("signed NXDOMAIN over DoH3 must carry TTL");
                    assert!(
                        nx_ttl >= Duration::from_secs(43) && nx_ttl <= Duration::from_secs(47),
                        "expected ~45s negative TTL after Age=15 deduction, got {nx_ttl:?}"
                    );

                    // 3. Tampered RRSIG fails closed with SignatureVerificationFailed.
                    let bad = resolver
                        .resolve(
                            ResolveRequest::new("bogus.example.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<aioduct::runtime::$runtime>()
                        .await
                        .unwrap_err();
                    assert_eq!(
                        bad.dns().and_then(DnsError::dnssec_validation_kind),
                        Some(DnssecValidationKind::SignatureVerificationFailed)
                    );
                })
                .unwrap();

                // Verify DNSSEC DO=1/CD=1 + Message ID 0 + Age deduction composed cleanly on 1 DoH3 conn!
                let requests = doh3.requests();
                assert!(!requests.is_empty());
                assert_eq!(doh3.accepted_connections(), 1);
                for req in &requests {
                    assert!(req.query.dnssec_ok);
                    assert!(req.query.cd);
                    assert_eq!(req.query.txid, 0);
                }
            }
        };
    }

    mod contract {
        #[cfg(feature = "tokio")]
        mod tokio {
            mod doh3 {
                use super::super::super::*;
                doh3_dnssec_test!(validation, TokioRuntime);
            }
        }

        #[cfg(feature = "smol")]
        mod smol {
            mod doh3 {
                use super::super::super::*;
                doh3_dnssec_test!(validation, SmolRuntime);
            }
        }

        #[cfg(feature = "compio")]
        mod compio {
            mod doh3 {
                use super::super::super::*;
                doh3_dnssec_test!(validation, CompioRuntime);
            }
        }
    }
}
