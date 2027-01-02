//! Multi-runtime integration contract tests for native Sans-IO DNS-over-TLS
//! (RFC 7858), DNS-over-HTTPS (RFC 8484), DNS-over-HTTP/3 (RFC 8484 over
//! RFC 9114), and DNS-over-QUIC (RFC 9250).
//!
//! Exercises identical scenarios symmetrically across `TokioRuntime`,
//! `SmolRuntime`, `CompioRuntime`, all three `Blocking*Client` wrappers, and
//! custom `SendMode`/`LocalMode` `RuntimeCompletion` runtimes (`AsyncIoTransport`)
//! against hermetic self-signed loopback TLS servers.

use std::time::Duration;

use aioduct::{AddressFamily, EndpointQuery, EndpointSelection};

#[cfg(any(feature = "dot", feature = "doq", feature = "doh3"))]
use super::mock_server::TransportKind;
#[cfg(feature = "doh3")]
use super::mock_tls_server::RecordedDoh3Request;
#[cfg(feature = "doh")]
use super::mock_tls_server::RecordedDohRequest;
#[cfg(feature = "doq")]
use super::mock_tls_server::RecordedDoqQuery;
#[cfg(feature = "dot")]
use super::mock_tls_server::RecordedDotQuery;

fn endpoint_query(host: &str) -> EndpointQuery {
    EndpointQuery {
        host: host.to_owned(),
        port: 8443,
        address_family: AddressFamily::Any,
        selection: EndpointSelection::Initial,
        timeout: Some(Duration::from_secs(5)),
    }
}

#[cfg(feature = "dot")]
fn assert_dot_happy_oracle(recorded: &[RecordedDotQuery], expected_sni: &str) {
    //= references/rfc/rfc7858.txt#section-3.1
    //= type=test
    //# By default, a DNS client desiring privacy from DNS over TLS from a
    //# particular server MUST establish a TCP connection to port 853 on the
    //# server, unless it has mutual agreement with its server to use a port
    //# other than port 853 for DNS over TLS.  Such another port MUST NOT be
    //# port 53 but MAY be from the "first-come, first-served" port range.
    //= references/rfc/rfc7858.txt#section-3.1
    //= type=test
    //# The first data exchange on this TCP
    //# connection MUST be the client and server initiating a TLS handshake
    //# using the procedure described in [RFC5246].
    //= references/rfc/rfc7858.txt#section-3.3
    //= type=test
    //# All messages (requests and responses) in the established TLS session
    //# MUST use the two-octet length field described in Section 4.2.2 of
    //# [RFC1035].  For reasons of efficiency, DNS clients and servers SHOULD
    //# pass the two-octet length field, and the message described by that
    //# length field, to the TCP layer at the same time (e.g., in a single
    //# "write" system call) to make it more likely that all the data will be
    //# transmitted in a single TCP segment ([RFC7766], Section 8).
    assert!(!recorded.is_empty(), "expected at least one DoT query");
    for entry in recorded {
        assert_eq!(entry.query.transport, TransportKind::Dot);
        assert_eq!(entry.sni.as_deref(), Some(expected_sni));
        assert_eq!(entry.alpn.as_deref(), Some(b"dot".as_slice()));
    }
}

#[cfg(feature = "dot")]
fn assert_dot_no_cleartext_oracle(
    accepted_connections: usize,
    cleartext_connections: usize,
    query_count: usize,
) {
    //= references/rfc/rfc7858.txt#section-3.1
    //= type=test
    //# DNS clients MUST NOT send and DNS servers MUST NOT
    //# respond to cleartext DNS messages on any port used for DNS over TLS
    //# (including, for example, after a failed TLS handshake).
    //= references/rfc/rfc8310.txt#section-5.1
    //= type=test
    //# A DNS client MUST NOT fall back from Strict Privacy to
    //# Opportunistic Privacy during the resolution of a given query, as this
    //# could invalidate the protection offered against attackers.
    //= references/rfc/rfc8310.txt#section-6.6
    //= type=test
    //# A DNS client requiring Strict Privacy MUST only attempt to connect to
    //# DNS servers for which at least one piece of authentication
    //# information is known.  The client MUST use the available verification
    //# mechanisms described in Section 8 to authenticate the server and MUST
    //# abort connections to a server when no verification mechanism
    //# succeeds.
    //= references/rfc/rfc8310.txt#section-8.1
    //= type=test
    //# In order to ensure proper
    //# authentication, DNS clients MUST verify the entire certification path
    //# per [RFC5280].
    assert!(
        accepted_connections >= 1,
        "expected TLS connection attempt to be observed by server"
    );
    assert_eq!(
        cleartext_connections, 0,
        "client must never send cleartext DNS bytes on a DoT port"
    );
    assert_eq!(
        query_count, 0,
        "no DNS query may be sent after TLS verification fails"
    );
}

#[cfg(feature = "doh")]
fn assert_doh_request_oracle(
    recorded: &[RecordedDohRequest],
    expected_version: http::Version,
    expected_sni: &str,
    expected_path_and_query: &str,
) {
    //= references/rfc/rfc8484.txt#section-4.1
    //= type=test
    //# When using the POST method, the DNS query is included as the message
    //# body of the HTTP request, and the Content-Type request header field
    //# indicates the media type of the message.
    //= references/rfc/rfc8484.txt#section-4.1
    //= type=test
    //# The DoH client SHOULD include an HTTP Accept request header field to
    //# indicate what type of content can be understood in response.
    //= references/rfc/rfc8484.txt#section-5
    //= type=test
    //# This protocol MUST be used with the https URI scheme [RFC7230].
    //= references/rfc/rfc8484.txt#section-5.4
    //= type=test
    //# In order to maximize interoperability, DoH clients and DoH servers
    //# MUST support the "application/dns-message" media type.
    //= references/rfc/rfc8484.txt#section-6
    //= type=test
    //# When using the POST method, the data payload for this media type MUST
    //# NOT be encoded and is used directly as the HTTP message body.
    //= references/rfc/rfc8484.txt#section-8.2
    //= type=test
    //# HTTP cookies SHOULD
    //# NOT be accepted by DOH clients unless they are explicitly required by
    //# a use case.
    assert!(!recorded.is_empty(), "expected at least one DoH request");
    for req in recorded {
        assert_eq!(req.version, expected_version);
        assert_eq!(req.method, http::Method::POST);
        assert_eq!(req.path_and_query, expected_path_and_query);
        assert_eq!(req.sni.as_deref(), Some(expected_sni));
        assert_eq!(req.content_type.as_deref(), Some("application/dns-message"));
        assert_eq!(req.accept.as_deref(), Some("application/dns-message"));
        assert_eq!(
            req.query.txid, 0,
            "DoH queries should use DNS message ID 0 (RFC 8484 §4.1)"
        );
        assert!(!req.has_cookie, "DoH client must not send Cookie headers");
        assert!(
            !req.has_user_agent,
            "DoH client should not leak User-Agent header"
        );
        assert!(
            !req.has_accept_language,
            "DoH client should not leak Accept-Language header"
        );
    }
}

#[cfg(any(feature = "doh", feature = "doh3"))]
fn assert_doh_no_redirect_oracle(redirect_trap_hits: usize) {
    //= references/rfc/rfc8484.txt#section-3
    //= type=test
    //# A DoH client MUST NOT use a different URI simply because it was
    //# discovered outside of the client's configuration (such as through
    //# HTTP/2 server push) or because a server offers an unsolicited
    //# response that appears to be a valid answer to a DNS query.
    assert_eq!(
        redirect_trap_hits, 0,
        "DoH/DoH3 client must never follow HTTP 3xx redirects to unconfigured URIs"
    );
}

#[cfg(any(feature = "doh", feature = "doh3"))]
fn assert_doh_oversized_stream_oracle(streamed_chunks_sent: usize, total_chunks_offered: usize) {
    //= references/rfc/rfc8484.txt#section-6
    //= type=test
    //# This media type
    //# restricts the maximum size of the DNS message to 65535 bytes.
    assert!(
        streamed_chunks_sent < total_chunks_offered,
        "DoH/DoH3 client must abort oversized streamed response incrementally ({streamed_chunks_sent}/{total_chunks_offered})"
    );
}

#[cfg(any(feature = "doh", feature = "doh3"))]
fn assert_doh_age_ttl_oracle(ttl: Option<Duration>, expected_remaining_secs: u64) {
    let remaining = ttl.expect("aged positive DoH/DoH3 answer should carry ttl");
    let min_expected = Duration::from_secs(expected_remaining_secs.saturating_sub(2));
    let max_expected = Duration::from_secs(expected_remaining_secs + 2);
    assert!(
        remaining >= min_expected && remaining <= max_expected,
        "expected ttl within ~{expected_remaining_secs}s, got {remaining:?}"
    );
}

#[cfg(feature = "doh3")]
fn assert_doh3_request_oracle(
    recorded: &[RecordedDoh3Request],
    expected_sni: &str,
    expected_path_and_query: &str,
) {
    //= references/rfc/rfc9114.txt#section-3.2
    //= type=test
    //# During connection establishment, HTTP/3 support is indicated by
    //# selecting the ALPN token "h3" in the TLS handshake.
    //= references/rfc/rfc8484.txt#section-4.1
    //= type=test
    //# When using the POST method, the DNS query is included as the message
    //# body of the HTTP request, and the Content-Type request header field
    //# indicates the media type of the message.
    //= references/rfc/rfc8484.txt#section-4.1
    //= type=test
    //# The DoH client SHOULD include an HTTP Accept request header field to
    //# indicate what type of content can be understood in response.
    //= references/rfc/rfc8484.txt#section-5.4
    //= type=test
    //# In order to maximize interoperability, DoH clients and DoH servers
    //# MUST support the "application/dns-message" media type.
    //= references/rfc/rfc8484.txt#section-8.2
    //= type=test
    //# HTTP cookies SHOULD
    //# NOT be accepted by DOH clients unless they are explicitly required by
    //# a use case.
    assert!(!recorded.is_empty(), "expected at least one DoH3 request");
    for req in recorded {
        assert_eq!(req.query.transport, TransportKind::Doh3);
        assert_eq!(req.alpn.as_deref(), Some(b"h3".as_slice()));
        assert_eq!(req.method, http::Method::POST);
        assert_eq!(req.path_and_query, expected_path_and_query);
        assert_eq!(req.sni.as_deref(), Some(expected_sni));
        assert_eq!(req.content_type.as_deref(), Some("application/dns-message"));
        assert_eq!(req.accept.as_deref(), Some("application/dns-message"));
        assert_eq!(
            req.query.txid, 0,
            "DoH3 queries should use DNS message ID 0 (RFC 8484 §4.1)"
        );
        assert!(!req.has_cookie, "DoH3 client must not send Cookie headers");
        assert!(
            !req.has_user_agent,
            "DoH3 client should not leak User-Agent header"
        );
        assert!(
            !req.has_accept_language,
            "DoH3 client should not leak Accept-Language header"
        );
    }
}

#[cfg(feature = "doq")]
fn assert_doq_happy_oracle(recorded: &[RecordedDoqQuery], expected_sni: &str) {
    //= references/rfc/rfc9250.txt#section-4.1
    //= type=test
    //# During connection establishment, DoQ support is indicated by selecting
    //# the Application-Layer Protocol Negotiation (ALPN) token "doq" in the
    //# crypto handshake.
    //= references/rfc/rfc9250.txt#section-8.1
    //= type=test
    //# The "doq" string identifies DoQ:
    //#
    //# Protocol:  DoQ
    //#
    //# Identification Sequence:  0x64 0x6F 0x71 ("doq")
    //= references/rfc/rfc9250.txt#section-4.2
    //= type=test
    //# The client MUST select the next available client-initiated
    //# bidirectional stream for each subsequent query on a QUIC connection,
    //# in conformance with the QUIC transport specification [RFC9000].
    //= references/rfc/rfc9250.txt#section-4.2
    //= type=test
    //# The client MUST send the DNS query over the selected stream and MUST
    //# indicate through the STREAM FIN mechanism that no further data will
    //# be sent on that stream.
    //= references/rfc/rfc9250.txt#section-4.2
    //= type=test
    //# All DNS messages (queries and responses) sent over DoQ connections
    //# MUST be encoded as a 2-octet length field followed by the message
    //# content as specified in [RFC1035].
    //= references/rfc/rfc9250.txt#section-4.2.1
    //= type=test
    //# When sending queries over a QUIC connection, the DNS Message ID MUST
    //# be set to 0.
    //= references/rfc/rfc9250.txt#section-5.4
    //= type=test
    //# *  If padding at the QUIC packet level is not available or not used,
    //#    DoQ MUST ensure that all DNS queries and responses are padded to a
    //#    small set of fixed sizes, using the EDNS(0) padding extension as
    //#    specified in [RFC7830].
    //= references/rfc/rfc7830.txt#section-3
    //= type=test
    //# The PADDING octets SHOULD be set to 0x00.
    //= references/rfc/rfc8467.txt#section-4.1
    //= type=test
    //# (1)  Clients SHOULD pad queries to the closest multiple of 128
    //#      octets.
    assert!(!recorded.is_empty(), "expected at least one DoQ query");
    for entry in recorded {
        assert_eq!(entry.query.transport, TransportKind::Doq);
        assert_eq!(entry.sni.as_deref(), Some(expected_sni));
        assert_eq!(entry.alpn.as_deref(), Some(b"doq".as_slice()));
        assert_eq!(
            entry.query.txid, 0,
            "DoQ queries must carry DNS Message ID 0 (RFC 9250 §4.2.1)"
        );
        assert!(
            entry.client_sent_fin,
            "DoQ client must send STREAM FIN immediately after the query (RFC 9250 §4.2)"
        );
        assert_eq!(
            entry.stream_id % 4,
            0,
            "DoQ client queries must use client-initiated bidirectional streams (got {})",
            entry.stream_id
        );
        assert!(
            entry.query.has_edns0 && entry.query.has_edns_padding,
            "DoQ client must pad outbound queries with zero-filled EDNS(0) Padding (RFC 9250 §5.4)"
        );
        //= references/rfc/rfc9250.txt#section-5.5.2
        //= type=test
        //# Clients and servers MUST NOT send
        //# the edns-tcp-keepalive EDNS(0) Option [RFC7828] in any messages sent
        //# on a DoQ connection (because it is specific to the use of TCP/TLS as
        //# a transport).
        assert!(
            !entry.query.has_edns_tcp_keepalive,
            "DoQ client must never send edns-tcp-keepalive (RFC 9250 §5.5.2)"
        );
        assert_eq!(
            entry.query.raw_wire_len % 128,
            0,
            "DoQ queries must be padded to a 128-octet multiple (RFC 8467 §4.1), got {}",
            entry.query.raw_wire_len
        );
    }
}

#[cfg(feature = "doq")]
fn assert_doq_cancellation_oracle(observed_stop_sending: bool) {
    //= references/rfc/rfc9250.txt#section-4.3.1
    //= type=test
    //# If a DoQ client wishes to cancel an outstanding
    //# request, it MUST issue a QUIC STOP_SENDING, and it SHOULD use the
    //# error code DOQ_REQUEST_CANCELLED.
    assert!(
        observed_stop_sending,
        "expected DoQ server to observe STOP_SENDING(DOQ_REQUEST_CANCELLED = 0x3)"
    );
}

#[cfg(feature = "doq")]
fn assert_doq_protocol_abort_oracle(observed_protocol_close: bool, label: &str) {
    //= references/rfc/rfc9250.txt#section-4.3.3
    //= type=test
    //# *  a client or server receives a message with a non-zero Message ID
    //= references/rfc/rfc9250.txt#section-4.3.3
    //= type=test
    //# *  a client or server receives a STREAM FIN before receiving all the
    //#    bytes for a message indicated in the 2-octet length field
    //= references/rfc/rfc9250.txt#section-4.3.3
    //= type=test
    //# *  a client receives a STREAM FIN before receiving all the expected
    //#    responses
    //= references/rfc/rfc9250.txt#section-4.3.3
    //= type=test
    //# *  a client receives a different number of responses on a stream than
    //#    expected (e.g., multiple responses to a query for an A record)
    //= references/rfc/rfc9250.txt#section-4.3.3
    //= type=test
    //# *  a client receives a STOP_SENDING request
    //= references/rfc/rfc9250.txt#section-4.3.3
    //= type=test
    //# *  an implementation receives a message containing the edns-tcp-
    //#    keepalive EDNS(0) Option [RFC7828] (see Section 5.5.2)
    //= references/rfc/rfc9250.txt#section-4.3.3
    //= type=test
    //# If a peer encounters such an error condition, it is considered a
    //# fatal error.  It SHOULD forcibly abort the connection using QUIC's
    //# CONNECTION_CLOSE mechanism and SHOULD use the DoQ error code
    //# DOQ_PROTOCOL_ERROR.
    //= references/rfc/rfc9250.txt#section-5.5.2
    //= type=test
    //# Clients and servers MUST NOT send
    //# the edns-tcp-keepalive EDNS(0) Option [RFC7828] in any messages sent
    //# on a DoQ connection (because it is specific to the use of TCP/TLS as
    //# a transport).
    assert!(
        observed_protocol_close,
        "expected DoQ server to observe CONNECTION_CLOSE(DOQ_PROTOCOL_ERROR = 0x2) for {label}"
    );
}

#[cfg(feature = "dot")]
macro_rules! dot_contract_mod {
    ($runtime:ident, $client:ident) => {
        pub(super) mod dot {
            use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
            use std::time::{Duration, Instant};

            use aioduct::dns::{DnsConfig, DnsResolver, LookupSource, NameServer};
            use aioduct::runtime::$runtime;
            use aioduct::{
                AddressFamily, AioductError, EndpointOutcome, Resolve, ResolveRequest,
                RuntimeCompletion, ServiceBindingQuery, $client as Client,
            };
            use aioduct_test_server::h1::{H1Server, hello};
            use futures_util::StreamExt;
            use http::StatusCode;

            use super::super::super::super::mock_server::{
                MockRecord, MockReply, ReplyGate, TYPE_A, TYPE_AAAA, TYPE_HTTPS,
                encode_alpn_param_value, encode_svc_param_wire,
            };
            use super::super::super::super::mock_tls_server::{DotAlpnMode, MockDotServer};
            use super::super::super::{
                assert_dot_happy_oracle, assert_dot_no_cleartext_oracle, endpoint_query,
            };

            #[test]
            fn dot_happy_path_a_aaaa_cname_nxdomain_discovery_alpn_and_split_chunks() {
                let server = MockDotServer::spawn(&["dot.example.test"], DotAlpnMode::Dot, |q| {
                    match (q.qname_lower.as_str(), q.qtype) {
                        ("dual.dot.test.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
                            name: "dual.dot.test.".to_owned(),
                            ttl: 60,
                            ip: Ipv4Addr::new(192, 0, 2, 20),
                        }])
                        .with_tcp_split_chunks(),
                        ("dual.dot.test.", TYPE_AAAA) => {
                            MockReply::noerror(vec![MockRecord::Aaaa {
                                name: "dual.dot.test.".to_owned(),
                                ttl: 60,
                                ip: "2001:db8::20".parse::<Ipv6Addr>().unwrap(),
                            }])
                        }
                        ("alias.dot.test.", TYPE_A) => MockReply::noerror(vec![
                            MockRecord::Cname {
                                name: "alias.dot.test.".to_owned(),
                                ttl: 60,
                                target: "target.dot.test.".to_owned(),
                            },
                            MockRecord::A {
                                name: "target.dot.test.".to_owned(),
                                ttl: 60,
                                ip: Ipv4Addr::new(198, 51, 100, 20),
                            },
                        ]),
                        ("svc.dot.test.", TYPE_HTTPS) => {
                            let mut params = Vec::new();
                            encode_svc_param_wire(
                                1,
                                &encode_alpn_param_value(&[b"h3", b"h2"]),
                                &mut params,
                            );
                            let mut reply = MockReply::noerror(vec![MockRecord::https_alias(
                                "svc.dot.test.",
                                60,
                                "edge.dot.test.",
                            )]);
                            reply.additionals = vec![
                                MockRecord::https_service(
                                    "edge.dot.test.",
                                    60,
                                    1,
                                    ".",
                                    params,
                                ),
                                MockRecord::A {
                                    name: "edge.dot.test.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::new(192, 0, 2, 25),
                                },
                            ];
                            reply
                        }
                        _ => MockReply::nxdomain_with_soa("dot.test.", 30),
                    }
                });

                let no_alpn_server =
                    MockDotServer::spawn(&["noalpn.example.test"], DotAlpnMode::None, |q| {
                        match (q.qname_lower.as_str(), q.qtype) {
                            ("plain-alpn.dot.test.", TYPE_A) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "plain-alpn.dot.test.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::new(203, 0, 113, 20),
                                }])
                            }
                            _ => MockReply::nxdomain_with_soa("dot.test.", 30),
                        }
                    });

                let ns = NameServer::dot(server.addr(), "dot.example.test").unwrap();
                assert!(ns.is_dot());
                assert_eq!(ns.tls_server_name(), Some("dot.example.test"));

                let cfg = DnsConfig::from_name_servers([ns])
                    .with_lookup_order([LookupSource::Dns])
                    .with_timeout(Duration::from_secs(3))
                    .with_attempts(1)
                    .with_cache_max_entries(0);
                let resolver = DnsResolver::builder()
                    .config(cfg)
                    .tls(server.trusted_connector())
                    .build()
                    .unwrap();

                let no_alpn_cfg = DnsConfig::from_name_servers([NameServer::dot(
                    no_alpn_server.addr(),
                    "noalpn.example.test",
                )
                .unwrap()])
                .with_lookup_order([LookupSource::Dns])
                .with_timeout(Duration::from_secs(3))
                .with_attempts(1)
                .with_cache_max_entries(0);
                let no_alpn_resolver = DnsResolver::builder()
                    .config(no_alpn_cfg)
                    .tls(no_alpn_server.trusted_connector())
                    .build()
                    .unwrap();

                $runtime::block_on(async {
                    // Dual-stack A + AAAA (including split-chunk DoT frame).
                    let addrs = resolver
                        .resolve(
                            ResolveRequest::new("dual.dot.test.", 443)
                                .with_address_family(AddressFamily::PreferIpv4),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(
                        addrs,
                        vec![
                            "192.0.2.20:443".parse::<SocketAddr>().unwrap(),
                            "[2001:db8::20]:443".parse::<SocketAddr>().unwrap(),
                        ]
                    );

                    // CNAME chain.
                    let alias_addrs = resolver
                        .resolve(
                            ResolveRequest::new("alias.dot.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(
                        alias_addrs,
                        vec!["198.51.100.20:443".parse::<SocketAddr>().unwrap()]
                    );

                    // Streaming endpoint discovery emits Addresses + NxDomain.
                    let mut stream = resolver
                        .resolve_endpoints(endpoint_query("dual.dot.test."))
                        .drive::<$runtime>();
                    let mut saw_v4 = false;
                    let mut saw_v6 = false;
                    while let Some(item) = stream.next().await {
                        if let EndpointOutcome::Addresses(found) = item.unwrap().outcome {
                            for addr in found {
                                if addr.is_ipv4() {
                                    saw_v4 = true;
                                } else {
                                    saw_v6 = true;
                                }
                            }
                        }
                    }
                    assert!(saw_v4 && saw_v6);

                    let mut nx_stream = resolver
                        .resolve_endpoints(endpoint_query("missing.dot.test."))
                        .drive::<$runtime>();
                    let mut saw_nx = false;
                    while let Some(item) = nx_stream.next().await {
                        if matches!(item.unwrap().outcome, EndpointOutcome::NxDomain) {
                            saw_nx = true;
                        }
                    }
                    assert!(saw_nx);

                    // HTTPS service binding over DoT (AliasMode + Additional ServiceMode + A glue).
                    let binding = resolver
                        .resolve_service_binding(ServiceBindingQuery::https("svc.dot.test.", 443))
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(binding.alias_target.as_deref(), Some("edge.dot.test."));
                    assert_eq!(binding.endpoints.len(), 1);
                    assert_eq!(binding.endpoints[0].target, "edge.dot.test.");
                    assert_eq!(
                        binding.endpoints[0].alpn,
                        vec![b"h3".to_vec(), b"h2".to_vec()]
                    );
                    assert_eq!(
                        binding.additional_addresses_for("edge.dot.test."),
                        &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 25))]
                    );

                    // Server that omits ALPN echo is accepted cleanly.
                    let no_alpn_addrs = no_alpn_resolver
                        .resolve(
                            ResolveRequest::new("plain-alpn.dot.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(
                        no_alpn_addrs,
                        vec!["203.0.113.20:443".parse::<SocketAddr>().unwrap()]
                    );
                })
                .unwrap();

                assert_dot_happy_oracle(&server.queries(), "dot.example.test");
                assert_eq!(server.cleartext_connections(), 0);
                assert_eq!(no_alpn_server.queries()[0].alpn, None);
            }

            #[test]
            fn dot_strict_tls_verification_wrong_alpn_and_zero_plaintext_fallback() {
                let server = MockDotServer::spawn(&["dot.example.test"], DotAlpnMode::Dot, |_| {
                    MockReply::noerror(vec![MockRecord::A {
                        name: "secure.dot.test.".to_owned(),
                        ttl: 60,
                        ip: Ipv4Addr::new(192, 0, 2, 21),
                    }])
                });
                let wrong_alpn =
                    MockDotServer::spawn(&["dot.example.test"], DotAlpnMode::WrongH2, |_| {
                        MockReply::noerror(vec![MockRecord::A {
                            name: "secure.dot.test.".to_owned(),
                            ttl: 60,
                            ip: Ipv4Addr::new(192, 0, 2, 22),
                        }])
                    });
                let tc_dot = MockDotServer::spawn(&["tc.dot.test"], DotAlpnMode::Dot, |_| {
                    MockReply::truncated()
                });
                let healthy_dot =
                    MockDotServer::spawn(&["healthy.dot.test"], DotAlpnMode::Dot, |_| {
                        MockReply::noerror(vec![MockRecord::A {
                            name: "tc-failover.dot.test.".to_owned(),
                            ttl: 60,
                            ip: Ipv4Addr::new(192, 0, 2, 23),
                        }])
                    });

                $runtime::block_on(async {
                    // 1. Untrusted CA (default WebPKI roots) fails TLS verification with zero cleartext fallback.
                    let untrusted_cfg = DnsConfig::from_name_servers([NameServer::dot(
                        server.addr(),
                        "dot.example.test",
                    )
                    .unwrap()])
                    .with_lookup_order([LookupSource::Dns])
                    .with_timeout(Duration::from_secs(3))
                    .with_attempts(1)
                    .with_cache_max_entries(0);
                    let untrusted = DnsResolver::from_config(untrusted_cfg);
                    let err = untrusted
                        .resolve(
                            ResolveRequest::new("secure.dot.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap_err();
                    assert!(
                        !err.is_timeout(),
                        "untrusted CA must fail immediately on TLS error, got {err:?}"
                    );
                    assert_eq!(
                        err.dns().and_then(aioduct::DnsError::tls_kind),
                        Some(aioduct::DnsTlsKind::Certificate),
                        "expected TLS certificate error for untrusted CA, got {err:?}"
                    );
                    assert_dot_no_cleartext_oracle(
                        server.accepted_connections(),
                        server.cleartext_connections(),
                        server.queries().len(),
                    );

                    // 2. Trusted CA but wrong SNI hostname is rejected.
                    let wrong_sni_cfg = DnsConfig::from_name_servers([NameServer::dot(
                        server.addr(),
                        "wrong-host.example.test",
                    )
                    .unwrap()])
                    .with_lookup_order([LookupSource::Dns])
                    .with_timeout(Duration::from_secs(3))
                    .with_attempts(1)
                    .with_cache_max_entries(0);
                    let wrong_sni = DnsResolver::builder()
                        .config(wrong_sni_cfg)
                        .tls(server.trusted_connector())
                        .build()
                        .unwrap();
                    let wrong_sni_err = wrong_sni
                        .resolve(
                            ResolveRequest::new("secure.dot.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap_err();
                    assert!(
                        !wrong_sni_err.is_timeout(),
                        "wrong SNI must fail immediately on TLS verification, got {wrong_sni_err:?}"
                    );
                    assert_eq!(
                        wrong_sni_err.dns().and_then(aioduct::DnsError::tls_kind),
                        Some(aioduct::DnsTlsKind::Certificate),
                        "expected TLS certificate error for wrong SNI, got {wrong_sni_err:?}"
                    );
                    assert_eq!(server.queries().len(), 0);
                    assert_eq!(server.cleartext_connections(), 0);

                    // 3. Wrong negotiated ALPN (`h2` instead of `dot`) is rejected.
                    let wrong_alpn_cfg = DnsConfig::from_name_servers([NameServer::dot(
                        wrong_alpn.addr(),
                        "dot.example.test",
                    )
                    .unwrap()])
                    .with_lookup_order([LookupSource::Dns])
                    .with_timeout(Duration::from_secs(3))
                    .with_attempts(1)
                    .with_cache_max_entries(0);
                    let wrong_alpn_resolver = DnsResolver::builder()
                        .config(wrong_alpn_cfg)
                        .tls(wrong_alpn.trusted_connector())
                        .build()
                        .unwrap();
                    let wrong_alpn_err = wrong_alpn_resolver
                        .resolve(
                            ResolveRequest::new("secure.dot.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap_err();
                    assert!(
                        !wrong_alpn_err.is_timeout(),
                        "wrong ALPN must fail immediately, got {wrong_alpn_err:?}"
                    );
                    assert_eq!(
                        wrong_alpn_err.dns().and_then(aioduct::DnsError::tls_kind),
                        Some(aioduct::DnsTlsKind::AlpnMismatch),
                        "expected ALPN mismatch error, got {wrong_alpn_err:?}"
                    );
                    assert_eq!(wrong_alpn.queries().len(), 0);

                    // 4. TC=1 on DoT fails over to next DoT server (never downgrades to plaintext TCP/UDP).
                    let failover_cfg = DnsConfig::from_name_servers([
                        NameServer::dot(tc_dot.addr(), "tc.dot.test").unwrap(),
                        NameServer::dot(healthy_dot.addr(), "healthy.dot.test").unwrap(),
                    ])
                    .with_lookup_order([LookupSource::Dns])
                    .with_timeout(Duration::from_secs(3))
                    .with_attempts(1)
                    .with_cache_max_entries(0);
                    let combined_tls = aioduct::tls::RustlsConnector::with_extra_roots(&[
                        aioduct::tls::Certificate::from_der(tc_dot.cert_der().to_vec()),
                        aioduct::tls::Certificate::from_der(healthy_dot.cert_der().to_vec()),
                    ]);
                    let failover = DnsResolver::builder()
                        .config(failover_cfg)
                        .tls(combined_tls)
                        .build()
                        .unwrap();
                    let addrs = failover
                        .resolve(
                            ResolveRequest::new("tc-failover.dot.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(addrs, vec!["192.0.2.23:443".parse::<SocketAddr>().unwrap()]);
                    assert_eq!(tc_dot.cleartext_connections(), 0);
                    assert_eq!(tc_dot.queries().len(), 1);
                    assert_eq!(healthy_dot.queries().len(), 1);
                })
                .unwrap();
            }

            #[test]
            fn dot_framing_hardening_and_deadline_cancellation() {
                let zero_len = MockDotServer::spawn(&["bad.dot.test"], DotAlpnMode::Dot, |_| {
                    MockReply::noerror(vec![]).with_tcp_zero_length_frame()
                });
                let mid_eof = MockDotServer::spawn(&["eof.dot.test"], DotAlpnMode::Dot, |_| {
                    MockReply::noerror(vec![MockRecord::A {
                        name: "eof.dot.test.".to_owned(),
                        ttl: 30,
                        ip: Ipv4Addr::new(192, 0, 2, 24),
                    }])
                    .with_tcp_mid_frame_eof()
                });
                let stalled_hs = MockDotServer::spawn_stalled_handshake(&["slow.dot.test"]);
                let stalled_reply =
                    MockDotServer::spawn(&["silent.dot.test"], DotAlpnMode::Dot, |_| {
                        MockReply::drop_silently()
                    });

                $runtime::block_on(async {
                    // Zero-length frame rejected.
                    let zero_err = DnsResolver::builder().config(
                        DnsConfig::from_name_servers([NameServer::dot(
                            zero_len.addr(),
                            "bad.dot.test",
                        )
                        .unwrap()])
                        .with_lookup_order([LookupSource::Dns])
                        .with_timeout(Duration::from_secs(2))
                        .with_attempts(1)
                        .with_cache_max_entries(0),
                    ).tls(zero_len.trusted_connector()).build().unwrap()
                    .resolve(
                        ResolveRequest::new("zero.dot.test.", 443)
                            .with_address_family(AddressFamily::Ipv4Only),
                    )
                    .drive::<$runtime>()
                    .await
                    .unwrap_err();
                    assert!(
                        !zero_err.is_timeout(),
                        "zero-length DoT frame must fail immediately, got {zero_err:?}"
                    );
                    assert!(
                        zero_err.to_string().contains("zero-length"),
                        "expected zero-length framing error, got {zero_err}"
                    );
                    assert_eq!(zero_len.queries().len(), 1);

                    // Mid-frame premature EOF rejected.
                    let eof_err = DnsResolver::builder().config(
                        DnsConfig::from_name_servers([NameServer::dot(
                            mid_eof.addr(),
                            "eof.dot.test",
                        )
                        .unwrap()])
                        .with_lookup_order([LookupSource::Dns])
                        .with_timeout(Duration::from_secs(2))
                        .with_attempts(1)
                        .with_cache_max_entries(0),
                    ).tls(mid_eof.trusted_connector()).build().unwrap()
                    .resolve(
                        ResolveRequest::new("eof.dot.test.", 443)
                            .with_address_family(AddressFamily::Ipv4Only),
                    )
                    .drive::<$runtime>()
                    .await
                    .unwrap_err();
                    assert!(
                        !eof_err.is_timeout(),
                        "mid-frame DoT EOF must fail immediately, got {eof_err:?}"
                    );
                    assert!(
                        eof_err.to_string().contains("prematurely"),
                        "expected premature EOF error, got {eof_err}"
                    );
                    assert_eq!(mid_eof.queries().len(), 1);

                    // Stalled TLS handshake bounded by overall deadline.
                    let hs_start = Instant::now();
                    let hs_err = DnsResolver::builder().config(
                        DnsConfig::from_name_servers([NameServer::dot(
                            stalled_hs.addr(),
                            "slow.dot.test",
                        )
                        .unwrap()])
                        .with_lookup_order([LookupSource::Dns])
                        .with_timeout(Duration::from_secs(5))
                        .with_attempts(1)
                        .with_cache_max_entries(0),
                    ).tls(stalled_hs.trusted_connector()).build().unwrap()
                    .resolve(
                        ResolveRequest::new("hang-hs.dot.test.", 443)
                            .with_address_family(AddressFamily::Ipv4Only)
                            .with_timeout(Some(Duration::from_millis(80))),
                    )
                    .drive::<$runtime>()
                    .await
                    .unwrap_err();
                    assert!(matches!(hs_err, AioductError::Timeout));
                    assert!(hs_start.elapsed() < Duration::from_secs(5));

                    // Stalled DNS reply after TLS handshake bounded by attempt timeout.
                    let reply_queries_before = stalled_reply.queries().len();
                    let reply_start = Instant::now();
                    let reply_err = DnsResolver::builder().config(
                        DnsConfig::from_name_servers([NameServer::dot(
                            stalled_reply.addr(),
                            "silent.dot.test",
                        )
                        .unwrap()])
                        .with_lookup_order([LookupSource::Dns])
                        .with_timeout(Duration::from_millis(250))
                        .with_attempts(1)
                        .with_cache_max_entries(0),
                    ).tls(stalled_reply.trusted_connector()).build().unwrap()
                    .resolve(
                        ResolveRequest::new("hang-reply.dot.test.", 443)
                            .with_address_family(AddressFamily::Ipv4Only),
                    )
                    .drive::<$runtime>()
                    .await
                    .unwrap_err();
                    assert!(matches!(
                        reply_err,
                        AioductError::Dns(aioduct::DnsError::TimedOut)
                    ));
                    assert!(reply_err.is_timeout());
                    assert!(reply_err.is_dns());
                    assert!(reply_start.elapsed() < Duration::from_secs(5));
                    assert!(
                        stalled_reply.queries().len() > reply_queries_before,
                        "expected stalled DoT query to reach server before timing out"
                    );
                })
                .unwrap();
            }

            #[test]
            fn dot_end_to_end_http_request_and_builder_validation() {
                // Constructor validation on HttpEngineBuilder::dns_over_tls.
                assert!(
                    Client::builder()
                        .dns_over_tls(IpAddr::V4(Ipv4Addr::UNSPECIFIED), "dns.google")
                        .is_err()
                );
                assert!(
                    Client::builder()
                        .dns_over_tls(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), "")
                        .is_err()
                );
                assert!(
                    Client::builder()
                        .dns_over_tls(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), "bad/host")
                        .is_err()
                );
                let _valid_v4 = Client::builder()
                    .dns_over_tls(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), "one.one.one.one")
                    .unwrap()
                    .build()
                    .unwrap();
                let _valid_v6 = Client::builder()
                    .dns_over_tls("2606:4700:4700::1111".parse().unwrap(), "one.one.one.one")
                    .unwrap()
                    .build()
                    .unwrap();

                let origin = H1Server::spawn(hello);
                let origin_port = origin.addr.port();

                let dot =
                    MockDotServer::spawn(&["resolver.dot.test"], DotAlpnMode::Dot, |q| {
                        match (q.qname_lower.as_str(), q.qtype) {
                            ("service.dot.test.", TYPE_A) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "service.dot.test.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }])
                            }
                            ("service.dot.test.", TYPE_AAAA) => {
                                MockReply::nodata_with_soa("dot.test.", 60)
                            }
                            _ => MockReply::nxdomain_with_soa("dot.test.", 60),
                        }
                    });

                let resolver = DnsResolver::builder().config(
                    DnsConfig::from_name_servers([NameServer::dot(
                        dot.addr(),
                        "resolver.dot.test",
                    )
                    .unwrap()])
                    .with_lookup_order([LookupSource::Dns])
                    .with_timeout(Duration::from_secs(3))
                    .with_attempts(1),
                ).tls(dot.trusted_connector()).build().unwrap();

                let client = Client::builder()
                    .resolver(resolver)
                    .timeout(Duration::from_secs(5))
                    .build()
                    .unwrap();

                $runtime::block_on(async {
                    let resp = client
                        .get(&format!("http://service.dot.test:{origin_port}/hello"))
                        .unwrap()
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(resp.status(), StatusCode::OK);
                    assert_eq!(resp.text().await.unwrap(), "hello aioduct");
                })
                .unwrap();

                assert_dot_happy_oracle(&dot.queries(), "resolver.dot.test");
            }

            #[test]
            fn dot_persistent_pipelining_out_of_order_reuse_and_close_after_one_recovery() {
                let aaaa_gate = ReplyGate::new();
                let aaaa_gate_bg = aaaa_gate.clone();
                let server =
                    MockDotServer::spawn(&["pipe.dot.test"], DotAlpnMode::Dot, move |q| match (
                        q.qname_lower.as_str(),
                        q.qtype,
                    ) {
                        ("ooo.dot.test.", TYPE_AAAA) => {
                            MockReply::noerror(vec![MockRecord::Aaaa {
                                name: "ooo.dot.test.".to_owned(),
                                ttl: 60,
                                ip: "2001:db8::87".parse::<Ipv6Addr>().unwrap(),
                            }])
                            .with_gate(aaaa_gate_bg.clone())
                        }
                        ("ooo.dot.test.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
                            name: "ooo.dot.test.".to_owned(),
                            ttl: 60,
                            ip: Ipv4Addr::new(192, 0, 2, 87),
                        }]),
                        ("hop1.dot.test.", TYPE_A) => MockReply::noerror(vec![MockRecord::Cname {
                            name: "hop1.dot.test.".to_owned(),
                            ttl: 60,
                            target: "hop2.dot.test.".to_owned(),
                        }]),
                        ("hop2.dot.test.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
                            name: "hop2.dot.test.".to_owned(),
                            ttl: 60,
                            ip: Ipv4Addr::new(192, 0, 2, 88),
                        }]),
                        ("followup.dot.test.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
                            name: "followup.dot.test.".to_owned(),
                            ttl: 60,
                            ip: Ipv4Addr::new(192, 0, 2, 89),
                        }]),
                        _ => MockReply::nxdomain_with_soa("dot.test.", 30),
                    });

                let resolver = DnsResolver::builder().config(
                    DnsConfig::from_name_servers([NameServer::dot(
                        server.addr(),
                        "pipe.dot.test",
                    )
                    .unwrap()])
                    .with_lookup_order([LookupSource::Dns])
                    .with_timeout(Duration::from_secs(3))
                    .with_attempts(1)
                    .with_cache_max_entries(0),
                ).tls(server.trusted_connector()).build().unwrap();

                $runtime::block_on(async {
                    // 1. Out-of-order pipelined dual-stack discovery over 1 TLS connection:
                    //    `A` arrives and resolves while `AAAA` is still gated in flight on
                    //    the same TLS connection, then `AAAA` resolves once ungated.
                    let mut stream = resolver
                        .resolve_endpoints(endpoint_query("ooo.dot.test."))
                        .drive::<$runtime>();
                    let first = stream.next().await.unwrap().unwrap();
                    assert!(matches!(
                        first.outcome,
                        EndpointOutcome::Addresses(ref addrs)
                            if addrs == &["192.0.2.87:8443".parse::<SocketAddr>().unwrap()]
                    ));
                    let wait_deadline = Instant::now() + Duration::from_secs(3);
                    while server.queries().len() < 2 && Instant::now() < wait_deadline {
                        $runtime::sleep(Duration::from_millis(5)).await;
                    }
                    assert!(
                        server.queries().len() >= 2,
                        "expected pipelined AAAA query to reach server while gated"
                    );
                    aaaa_gate.open();
                    let second = stream.next().await.unwrap().unwrap();
                    assert!(matches!(
                        second.outcome,
                        EndpointOutcome::Addresses(ref addrs)
                            if addrs == &["[2001:db8::87]:8443".parse::<SocketAddr>().unwrap()]
                    ));
                    assert!(stream.next().await.is_none());

                    // 2. Two-hop split CNAME chain + follow-up query reuse the same TLS conn.
                    let hop_addrs = resolver
                        .resolve(
                            ResolveRequest::new("hop1.dot.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(
                        hop_addrs,
                        vec!["192.0.2.88:443".parse::<SocketAddr>().unwrap()]
                    );

                    let followup = resolver
                        .resolve(
                            ResolveRequest::new("followup.dot.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(
                        followup,
                        vec!["192.0.2.89:443".parse::<SocketAddr>().unwrap()]
                    );

                    assert_eq!(
                        server.accepted_connections(),
                        1,
                        "dual-stack pipelining, split CNAME hops, and follow-up DoT queries must reuse 1 TLS connection"
                    );

                    drop(resolver);
                    let close_deadline = Instant::now() + Duration::from_secs(5);
                    while server.closed_connections() < 1 && Instant::now() < close_deadline {
                        $runtime::sleep(Duration::from_millis(5)).await;
                    }
                    assert!(
                        server.closed_connections() >= 1,
                        "dropping DoT resolver must tear down pooled TLS connection promptly"
                    );

                    // 3. Legacy close-after-one-query DoT server (RFC 7858 §3.4) recovers
                    //    transparently for concurrent dual-stack + sequential queries.
                    //= references/rfc/rfc7858.txt#section-3.4
                    //= type=test
                    //# As with current DNS over TCP, clients
                    //# MUST handle abrupt closes and be prepared to reestablish connections
                    //# and/or retry queries.
                    let one_shot = MockDotServer::spawn_close_after_one(
                        &["oneshot.dot.test"],
                        DotAlpnMode::Dot,
                        |q| match (q.qname_lower.as_str(), q.qtype) {
                            ("dual.oneshot.test.", TYPE_A) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "dual.oneshot.test.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::new(192, 0, 2, 90),
                                }])
                            }
                            ("dual.oneshot.test.", TYPE_AAAA) => {
                                MockReply::noerror(vec![MockRecord::Aaaa {
                                    name: "dual.oneshot.test.".to_owned(),
                                    ttl: 60,
                                    ip: "2001:db8::90".parse::<Ipv6Addr>().unwrap(),
                                }])
                            }
                            ("next.oneshot.test.", TYPE_A) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "next.oneshot.test.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::new(192, 0, 2, 91),
                                }])
                            }
                            _ => MockReply::nxdomain_with_soa("oneshot.test.", 30),
                        },
                    );
                    let one_shot_resolver = DnsResolver::builder().config(
                        DnsConfig::from_name_servers([NameServer::dot(
                            one_shot.addr(),
                            "oneshot.dot.test",
                        )
                        .unwrap()])
                        .with_lookup_order([LookupSource::Dns])
                        .with_timeout(Duration::from_secs(3))
                        .with_attempts(1)
                        .with_cache_max_entries(0),
                    ).tls(one_shot.trusted_connector()).build().unwrap();

                    let dual = one_shot_resolver
                        .resolve(
                            ResolveRequest::new("dual.oneshot.test.", 443)
                                .with_address_family(AddressFamily::PreferIpv4),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(
                        dual,
                        vec![
                            "192.0.2.90:443".parse::<SocketAddr>().unwrap(),
                            "[2001:db8::90]:443".parse::<SocketAddr>().unwrap(),
                        ]
                    );
                    let next = one_shot_resolver
                        .resolve(
                            ResolveRequest::new("next.oneshot.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(next, vec!["192.0.2.91:443".parse::<SocketAddr>().unwrap()]);
                })
                .unwrap();
            }
        }
    };
}

#[cfg(feature = "doh")]
macro_rules! doh_contract_mod {
    ($runtime:ident, $client:ident) => {
        pub(super) mod doh {
            use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
            use std::sync::Arc;
            use std::sync::atomic::{AtomicUsize, Ordering};
            use std::time::{Duration, Instant};

            use aioduct::dns::{DnsConfig, DnsResolver, LookupSource, NameServer};
            use aioduct::runtime::$runtime;
            use aioduct::{
                AddressFamily, AioductError, EndpointOutcome, Resolve, ResolveRequest,
                RuntimeCompletion, ServiceBindingQuery, $client as Client,
            };
            use aioduct_test_server::h1::{H1Server, hello};
            use futures_util::StreamExt;
            use http::{StatusCode, Version};

            use super::super::super::super::mock_server::{
                MockRecord, MockReply, ReplyGate, TYPE_A, TYPE_AAAA, TYPE_HTTPS,
                encode_alpn_param_value, encode_svc_param_wire,
            };
            use super::super::super::super::mock_tls_server::{
                DohAlpnMode, DohServerHooks, MockDohReply, MockDohServer,
            };
            use super::super::super::{
                assert_doh_age_ttl_oracle, assert_doh_no_redirect_oracle,
                assert_doh_oversized_stream_oracle, assert_doh_request_oracle, endpoint_query,
            };

            #[test]
            fn doh_http2_and_http1_happy_path_cname_nxdomain_discovery_custom_path_and_age() {
                let h2_server = MockDohServer::spawn(
                    &["doh2.example.test"],
                    DohAlpnMode::Http2AndHttp1,
                    |req| match (req.query.qname_lower.as_str(), req.query.qtype) {
                        ("dual.doh.test.", TYPE_A) => {
                            MockDohReply::ok(MockReply::noerror(vec![MockRecord::A {
                                name: "dual.doh.test.".to_owned(),
                                ttl: 100,
                                ip: Ipv4Addr::new(192, 0, 2, 40),
                            }]))
                            .with_content_type(Some("Application/DNS-Message; charset=binary"))
                            .with_set_cookie("tracker=forbidden; Path=/")
                            .with_age("40")
                        }
                        ("dual.doh.test.", TYPE_AAAA) => {
                            MockDohReply::ok(MockReply::noerror(vec![MockRecord::Aaaa {
                                name: "dual.doh.test.".to_owned(),
                                ttl: 120,
                                ip: "2001:db8::40".parse::<Ipv6Addr>().unwrap(),
                            }]))
                        }
                        ("alias.doh.test.", TYPE_A) => MockDohReply::ok(MockReply::noerror(vec![
                            MockRecord::Cname {
                                name: "alias.doh.test.".to_owned(),
                                ttl: 60,
                                target: "target.doh.test.".to_owned(),
                            },
                            MockRecord::A {
                                name: "target.doh.test.".to_owned(),
                                ttl: 60,
                                ip: Ipv4Addr::new(198, 51, 100, 40),
                            },
                        ])),
                        ("stale-aged.doh.test.", TYPE_A) => {
                            MockDohReply::ok(MockReply::noerror(vec![MockRecord::A {
                                name: "stale-aged.doh.test.".to_owned(),
                                ttl: 60,
                                ip: Ipv4Addr::new(203, 0, 113, 40),
                            }]))
                            .with_age("120")
                        }
                        ("svc.doh.test.", TYPE_HTTPS) => {
                            let mut params = Vec::new();
                            encode_svc_param_wire(
                                1,
                                &encode_alpn_param_value(&[b"h2"]),
                                &mut params,
                            );
                            encode_svc_param_wire(3, &8443u16.to_be_bytes(), &mut params);
                            let mut reply = MockReply::noerror(vec![MockRecord::https_service(
                                "svc.doh.test.",
                                100,
                                1,
                                ".",
                                params,
                            )]);
                            reply.additionals = vec![MockRecord::A {
                                name: "svc.doh.test.".to_owned(),
                                ttl: 100,
                                ip: Ipv4Addr::new(192, 0, 2, 45),
                            }];
                            MockDohReply::ok(reply).with_age("40")
                        }
                        _ => MockDohReply::ok(MockReply::nxdomain_with_soa("doh.test.", 30)),
                    },
                );

                let h1_server =
                    MockDohServer::spawn(&["doh1.example.test"], DohAlpnMode::Http1Only, |req| {
                        match (req.query.qname_lower.as_str(), req.query.qtype) {
                            ("h1.doh.test.", TYPE_A) => {
                                MockDohReply::ok(MockReply::noerror(vec![MockRecord::A {
                                    name: "h1.doh.test.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::new(192, 0, 2, 41),
                                }]))
                            }
                            _ => MockDohReply::ok(MockReply::nxdomain_with_soa("doh.test.", 30)),
                        }
                    });

                let no_alpn_server =
                    MockDohServer::spawn(&["noalpn.doh.test"], DohAlpnMode::NoAlpn, |_| {
                        MockDohReply::ok(MockReply::noerror(vec![MockRecord::A {
                            name: "noalpn.doh.test.".to_owned(),
                            ttl: 60,
                            ip: Ipv4Addr::new(192, 0, 2, 42),
                        }]))
                    });

                let h2_url = "https://doh2.example.test/custom/dns-query?profile=strict";
                let h2_ns = NameServer::doh(h2_server.addr(), h2_url).unwrap();
                assert!(h2_ns.is_doh());
                assert_eq!(h2_ns.doh_endpoint_url(), Some(h2_url));

                let h2_resolver = DnsResolver::builder().config(
                    DnsConfig::from_name_servers([h2_ns])
                        .with_lookup_order([LookupSource::Dns])
                        .with_timeout(Duration::from_secs(3))
                        .with_attempts(1)
                        .with_cache_max_entries(64),
                ).tls(h2_server.trusted_connector()).build().unwrap();

                let h1_resolver = DnsResolver::builder().config(
                    DnsConfig::from_name_servers([NameServer::doh(
                        h1_server.addr(),
                        "https://doh1.example.test/dns-query",
                    )
                    .unwrap()])
                    .with_lookup_order([LookupSource::Dns])
                    .with_timeout(Duration::from_secs(3))
                    .with_attempts(1)
                    .with_cache_max_entries(0),
                ).tls(h1_server.trusted_connector()).build().unwrap();

                let no_alpn_resolver = DnsResolver::builder().config(
                    DnsConfig::from_name_servers([NameServer::doh(
                        no_alpn_server.addr(),
                        "https://noalpn.doh.test/dns-query",
                    )
                    .unwrap()])
                    .with_lookup_order([LookupSource::Dns])
                    .with_timeout(Duration::from_secs(3))
                    .with_attempts(1)
                    .with_cache_max_entries(0),
                ).tls(no_alpn_server.trusted_connector()).build().unwrap();

                $runtime::block_on(async {
                    // 1. Streaming endpoint discovery over HTTP/2 verifies Age=40 reduces 100s TTL to ~60s.
                    let mut stream = h2_resolver
                        .resolve_endpoints(endpoint_query("dual.doh.test."))
                        .drive::<$runtime>();
                    let mut v4_ttl = None;
                    let mut saw_v6 = false;
                    while let Some(item) = stream.next().await {
                        let ans = item.unwrap();
                        if let EndpointOutcome::Addresses(addrs) = ans.outcome {
                            if addrs.iter().any(SocketAddr::is_ipv4) {
                                v4_ttl = ans.ttl;
                            }
                            if addrs.iter().any(SocketAddr::is_ipv6) {
                                saw_v6 = true;
                            }
                        }
                    }
                    assert!(saw_v6);
                    assert_doh_age_ttl_oracle(v4_ttl, 60);

                    // 2. CNAME chain over HTTP/2 (also proves Set-Cookie from query 1 was NOT echoed!).
                    let alias = h2_resolver
                        .resolve(
                            ResolveRequest::new("alias.doh.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(
                        alias,
                        vec!["198.51.100.40:443".parse::<SocketAddr>().unwrap()]
                    );

                    // 3. Age >= TTL resolves cleanly without caching (2 calls -> 2 upstream queries).
                    let before_aged = h2_server.requests().len();
                    for _ in 0..2 {
                        let addrs = h2_resolver
                            .resolve(
                                ResolveRequest::new("stale-aged.doh.test.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(
                            addrs,
                            vec!["203.0.113.40:443".parse::<SocketAddr>().unwrap()]
                        );
                    }
                    assert_eq!(h2_server.requests().len(), before_aged + 2);

                    // 4. NXDOMAIN over HTTP/2.
                    let mut nx_stream = h2_resolver
                        .resolve_endpoints(endpoint_query("missing.doh.test."))
                        .drive::<$runtime>();
                    let mut saw_nx = false;
                    while let Some(item) = nx_stream.next().await {
                        if matches!(item.unwrap().outcome, EndpointOutcome::NxDomain) {
                            saw_nx = true;
                        }
                    }
                    assert!(saw_nx);

                    // 4b. HTTPS service binding over DoH HTTP/2 verifies Age=40 subtracts from 100s TTL.
                    let binding = h2_resolver
                        .resolve_service_binding(ServiceBindingQuery::https("svc.doh.test.", 443))
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(binding.endpoints.len(), 1);
                    assert_eq!(binding.endpoints[0].target, "svc.doh.test.");
                    assert_eq!(binding.endpoints[0].port, Some(8443));
                    assert_eq!(binding.endpoints[0].alpn, vec![b"h2".to_vec()]);
                    assert_eq!(
                        binding.additional_addresses_for("svc.doh.test."),
                        &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 45))]
                    );
                    assert_doh_age_ttl_oracle(binding.ttl, 60);

                    // 5. HTTP/1.1 fallback when server negotiates `http/1.1` ALPN.
                    let h1_addrs = h1_resolver
                        .resolve(
                            ResolveRequest::new("h1.doh.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(
                        h1_addrs,
                        vec!["192.0.2.41:443".parse::<SocketAddr>().unwrap()]
                    );

                    // 6. HTTP/1.1 fallback when server omits ALPN echo.
                    let no_alpn_addrs = no_alpn_resolver
                        .resolve(
                            ResolveRequest::new("noalpn.doh.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(
                        no_alpn_addrs,
                        vec!["192.0.2.42:443".parse::<SocketAddr>().unwrap()]
                    );
                })
                .unwrap();

                assert_doh_request_oracle(
                    &h2_server.requests(),
                    Version::HTTP_2,
                    "doh2.example.test",
                    "/custom/dns-query?profile=strict",
                );
                assert_doh_request_oracle(
                    &h1_server.requests(),
                    Version::HTTP_11,
                    "doh1.example.test",
                    "/dns-query",
                );
                assert_eq!(
                    h1_server.requests()[0].host_or_authority.as_deref(),
                    Some("doh1.example.test")
                );
                assert_eq!(no_alpn_server.requests()[0].alpn, None);
                assert_eq!(no_alpn_server.requests()[0].version, Version::HTTP_11);
            }

            #[test]
            fn doh_strict_tls_wrong_alpn_and_no_redirect_follow() {
                let server =
                    MockDohServer::spawn(&["doh.example.test"], DohAlpnMode::Http2AndHttp1, |_| {
                        MockDohReply::ok(MockReply::noerror(vec![MockRecord::A {
                            name: "secure.doh.test.".to_owned(),
                            ttl: 60,
                            ip: Ipv4Addr::new(192, 0, 2, 50),
                        }]))
                    });
                let wrong_alpn =
                    MockDohServer::spawn(&["doh.example.test"], DohAlpnMode::WrongDot, |_| {
                        MockDohReply::ok(MockReply::noerror(vec![MockRecord::A {
                            name: "secure.doh.test.".to_owned(),
                            ttl: 60,
                            ip: Ipv4Addr::new(192, 0, 2, 51),
                        }]))
                    });

                // Plain HTTP trap server: DoH must NEVER follow a 302 redirect to it.
                let trap_hits = Arc::new(AtomicUsize::new(0));
                let trap_hits_bg = Arc::clone(&trap_hits);
                let trap_server = H1Server::spawn(move |req| {
                    let hits = Arc::clone(&trap_hits_bg);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        hello(req).await
                    }
                });
                let trap_url = format!("http://{}/dns-query", trap_server.addr);
                let redirect_server =
                    MockDohServer::spawn(&["redir.doh.test"], DohAlpnMode::Http1Only, move |_| {
                        MockDohReply::Redirect {
                            status: StatusCode::FOUND,
                            location: trap_url.clone(),
                        }
                    });

                $runtime::block_on(async {
                    // 1. Untrusted CA rejected with zero cleartext traffic.
                    let untrusted = DnsResolver::from_config(
                        DnsConfig::from_name_servers([NameServer::doh(
                            server.addr(),
                            "https://doh.example.test/dns-query",
                        )
                        .unwrap()])
                        .with_lookup_order([LookupSource::Dns])
                        .with_timeout(Duration::from_secs(3))
                        .with_attempts(1)
                        .with_cache_max_entries(0),
                    );
                    let err = untrusted
                        .resolve(
                            ResolveRequest::new("secure.doh.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap_err();
                    assert!(
                        !err.is_timeout(),
                        "untrusted CA must fail immediately on TLS error, got {err:?}"
                    );
                    assert_eq!(
                        err.dns().and_then(aioduct::DnsError::tls_kind),
                        Some(aioduct::DnsTlsKind::Certificate),
                        "expected TLS certificate error for untrusted CA, got {err:?}"
                    );
                    assert!(server.accepted_connections() >= 1);
                    assert_eq!(server.cleartext_connections(), 0);
                    assert!(server.requests().is_empty());

                    // 2. Wrong SNI hostname rejected.
                    let wrong_sni = DnsResolver::builder().config(
                        DnsConfig::from_name_servers([NameServer::doh(
                            server.addr(),
                            "https://wrong.example.test/dns-query",
                        )
                        .unwrap()])
                        .with_lookup_order([LookupSource::Dns])
                        .with_timeout(Duration::from_secs(3))
                        .with_attempts(1)
                        .with_cache_max_entries(0),
                    ).tls(server.trusted_connector()).build().unwrap();
                    let wrong_sni_err = wrong_sni
                        .resolve(
                            ResolveRequest::new("secure.doh.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap_err();
                    assert!(
                        !wrong_sni_err.is_timeout(),
                        "wrong SNI must fail immediately on TLS verification, got {wrong_sni_err:?}"
                    );
                    assert_eq!(
                        wrong_sni_err.dns().and_then(aioduct::DnsError::tls_kind),
                        Some(aioduct::DnsTlsKind::Certificate),
                        "expected TLS certificate error for wrong SNI, got {wrong_sni_err:?}"
                    );
                    assert!(server.requests().is_empty());

                    // 3. Wrong ALPN (`dot`) rejected.
                    let bad_alpn = DnsResolver::builder().config(
                        DnsConfig::from_name_servers([NameServer::doh(
                            wrong_alpn.addr(),
                            "https://doh.example.test/dns-query",
                        )
                        .unwrap()])
                        .with_lookup_order([LookupSource::Dns])
                        .with_timeout(Duration::from_secs(3))
                        .with_attempts(1)
                        .with_cache_max_entries(0),
                    ).tls(wrong_alpn.trusted_connector()).build().unwrap();
                    let bad_alpn_err = bad_alpn
                        .resolve(
                            ResolveRequest::new("secure.doh.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap_err();
                    assert!(
                        !bad_alpn_err.is_timeout(),
                        "wrong DoH ALPN must fail immediately, got {bad_alpn_err:?}"
                    );
                    assert_eq!(
                        bad_alpn_err.dns().and_then(aioduct::DnsError::tls_kind),
                        Some(aioduct::DnsTlsKind::AlpnMismatch),
                        "expected ALPN mismatch error, got {bad_alpn_err:?}"
                    );
                    assert!(wrong_alpn.requests().is_empty());

                    // 4. 302 redirect rejected without contacting trap URL.
                    let redir_resolver = DnsResolver::builder().config(
                        DnsConfig::from_name_servers([NameServer::doh(
                            redirect_server.addr(),
                            "https://redir.doh.test/dns-query",
                        )
                        .unwrap()])
                        .with_lookup_order([LookupSource::Dns])
                        .with_timeout(Duration::from_secs(3))
                        .with_attempts(1)
                        .with_cache_max_entries(0),
                    ).tls(redirect_server.trusted_connector()).build().unwrap();
                    let redir_err = redir_resolver
                        .resolve(
                            ResolveRequest::new("redir.doh.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap_err();
                    assert!(
                        !redir_err.is_timeout(),
                        "302 redirect must fail immediately, got {redir_err:?}"
                    );
                    assert!(
                        redir_err.to_string().contains("302"),
                        "expected non-200 HTTP 302 error, got {redir_err}"
                    );
                    assert_doh_no_redirect_oracle(trap_hits.load(Ordering::SeqCst));
                })
                .unwrap();
            }

            #[test]
            fn doh_protocol_hardening_status_content_type_oversized_body_and_deadlines() {
                const STREAM_CHUNK_SIZE: usize = 8192;
                const STREAM_CHUNK_COUNT: usize = 40; // 327,680 bytes >> 65,535 limit

                let bad_h1 = MockDohServer::spawn(
                    &["hard.doh.test"],
                    DohAlpnMode::Http1Only,
                    |req| match req.query.qname_lower.as_str() {
                        "status503.doh.test." => MockDohReply::ok(MockReply::noerror(vec![]))
                            .with_status(StatusCode::SERVICE_UNAVAILABLE),
                        "wrong-ct.doh.test." => MockDohReply::ok(MockReply::noerror(vec![]))
                            .with_content_type(Some("application/dns-json")),
                        "missing-ct.doh.test." => {
                            MockDohReply::ok(MockReply::noerror(vec![])).with_content_type(None)
                        }
                        "empty.doh.test." => MockDohReply::EmptyBody {
                            status: StatusCode::OK,
                            content_type: "application/dns-message".to_owned(),
                        },
                        "huge-cl.doh.test." => MockDohReply::OversizedContentLength {
                            total_bytes: 70_000,
                        },
                        "huge-stream.doh.test." => MockDohReply::OversizedStreamed {
                            chunk_size: STREAM_CHUNK_SIZE,
                            chunk_count: STREAM_CHUNK_COUNT,
                        },
                        _ => MockDohReply::HangBeforeHeaders { gate: None },
                    },
                );

                let huge_h2 =
                    MockDohServer::spawn(&["huge-h2.doh.test"], DohAlpnMode::Http2Only, |req| {
                        match req.query.qname_lower.as_str() {
                            "huge-stream.doh.test." => MockDohReply::OversizedStreamed {
                                chunk_size: STREAM_CHUNK_SIZE,
                                chunk_count: STREAM_CHUNK_COUNT,
                            },
                            "status503.doh.test." => {
                                MockDohReply::ok(MockReply::noerror(vec![MockRecord::A {
                                    name: "status503.doh.test.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::new(192, 0, 2, 55),
                                }]))
                            }
                            _ => MockDohReply::HangBeforeHeaders { gate: None },
                        }
                    });

                let stalled_hs = MockDohServer::spawn_stalled_handshake(&["slow.doh.test"]);

                let h1_resolver = DnsResolver::builder().config(
                    DnsConfig::from_name_servers([NameServer::doh(
                        bad_h1.addr(),
                        "https://hard.doh.test/dns-query",
                    )
                    .unwrap()])
                    .with_lookup_order([LookupSource::Dns])
                    .with_timeout(Duration::from_secs(3))
                    .with_attempts(1)
                    .with_cache_max_entries(0),
                ).tls(bad_h1.trusted_connector()).build().unwrap();

                let h2_resolver = DnsResolver::builder().config(
                    DnsConfig::from_name_servers([NameServer::doh(
                        huge_h2.addr(),
                        "https://huge-h2.doh.test/dns-query",
                    )
                    .unwrap()])
                    .with_lookup_order([LookupSource::Dns])
                    .with_timeout(Duration::from_secs(3))
                    .with_attempts(1)
                    .with_cache_max_entries(0),
                ).tls(huge_h2.trusted_connector()).build().unwrap();

                $runtime::block_on(async {
                    for (host, expected_cause) in [
                        ("status503.doh.test.", "503"),
                        ("wrong-ct.doh.test.", "Content-Type"),
                        ("missing-ct.doh.test.", "Content-Type"),
                        ("empty.doh.test.", "zero-byte"),
                        ("huge-cl.doh.test.", "65535"),
                        ("huge-stream.doh.test.", "65535"),
                    ] {
                        let err = h1_resolver
                            .resolve(
                                ResolveRequest::new(host, 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap_err();
                        assert!(
                            !err.is_timeout(),
                            "DoH hardening case {host} must fail immediately, got {err:?}"
                        );
                        assert!(
                            err.to_string().contains(expected_cause),
                            "expected DoH hardening error for {host} containing `{expected_cause}`, got {err}"
                        );
                    }

                    // Oversized streamed body over HTTP/2 also aborts incrementally.
                    let h2_stream_err = h2_resolver
                        .resolve(
                            ResolveRequest::new("huge-stream.doh.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap_err();
                    assert!(
                        !h2_stream_err.is_timeout(),
                        "oversized H2 stream must fail immediately, got {h2_stream_err:?}"
                    );
                    assert!(
                        h2_stream_err.to_string().contains("65535"),
                        "expected 65535-byte limit error on H2 stream, got {h2_stream_err}"
                    );

                    // Non-200 HTTP 503 on primary DoH server fails over cleanly to healthy H2 DoH server.
                    let failover_tls = aioduct::tls::RustlsConnector::with_extra_roots(&[
                        aioduct::tls::Certificate::from_der(bad_h1.cert_der().to_vec()),
                        aioduct::tls::Certificate::from_der(huge_h2.cert_der().to_vec()),
                    ]);
                    let failover_resolver = DnsResolver::builder().config(
                        DnsConfig::from_name_servers([
                            NameServer::doh(bad_h1.addr(), "https://hard.doh.test/dns-query")
                                .unwrap(),
                            NameServer::doh(huge_h2.addr(), "https://huge-h2.doh.test/dns-query")
                                .unwrap(),
                        ])
                        .with_lookup_order([LookupSource::Dns])
                        .with_timeout(Duration::from_secs(3))
                        .with_attempts(1)
                        .with_cache_max_entries(0),
                    ).tls(failover_tls).build().unwrap();
                    let failover_addrs = failover_resolver
                        .resolve(
                            ResolveRequest::new("status503.doh.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(
                        failover_addrs,
                        vec!["192.0.2.55:443".parse::<SocketAddr>().unwrap()]
                    );

                    // 1. Deterministic mid-flight HTTP/2 cancellation: wait until the server
                    //    confirms receipt of the H2 POST request on the pooled connection,
                    //    then drop the resolve future — HTTP/2 sends RST_STREAM while keeping
                    //    the shared multiplexed connection healthy.
                    let h2_reqs_before_cancel = huge_h2.requests().len();
                    let h2_accepted_before_cancel = huge_h2.accepted_connections();
                    {
                        let resolve_fut = std::pin::pin!(
                            h2_resolver
                                .resolve(
                                    ResolveRequest::new("hang-h2.doh.test.", 443)
                                        .with_address_family(AddressFamily::Ipv4Only),
                                )
                                .drive::<$runtime>()
                        );
                        let arrive_fut = std::pin::pin!(async {
                            let arrival_deadline = Instant::now() + Duration::from_secs(5);
                            while huge_h2.requests().len() <= h2_reqs_before_cancel
                                && Instant::now() < arrival_deadline
                            {
                                $runtime::sleep(Duration::from_millis(5)).await;
                            }
                            assert!(
                                huge_h2.requests().len() > h2_reqs_before_cancel,
                                "timed out waiting for mid-flight H2 DoH request to arrive"
                            );
                        });
                        match futures_util::future::select(resolve_fut, arrive_fut).await {
                            futures_util::future::Either::Right(((), _dropped_resolve)) => {}
                            futures_util::future::Either::Left((early, _)) => {
                                panic!("stalled H2 DoH query finished unexpectedly: {early:?}");
                            }
                        }
                    }
                    assert_eq!(
                        huge_h2.accepted_connections(),
                        h2_accepted_before_cancel,
                        "mid-flight H2 query should multiplex over the existing pooled connection"
                    );

                    // 2. Stalled HTTP/2 response bounded by deadline while keeping the
                    //    shared H2 connection healthy for subsequent lookups.
                    let h2_reqs_before_dl = huge_h2.requests().len();
                    let h2_start = Instant::now();
                    let h2_err = h2_resolver
                        .resolve(
                            ResolveRequest::new("hang-h2.doh.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only)
                                .with_timeout(Some(Duration::from_millis(250))),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap_err();
                    assert!(matches!(h2_err, AioductError::Timeout));
                    assert!(h2_start.elapsed() < Duration::from_secs(5));
                    assert!(
                        huge_h2.requests().len() > h2_reqs_before_dl,
                        "expected deadline-timed-out H2 query to reach server"
                    );
                    assert_eq!(
                        huge_h2.accepted_connections(),
                        h2_accepted_before_cancel,
                        "timed-out H2 stream should reuse the same pooled connection"
                    );

                    // 3. Subsequent healthy query still succeeds on the same pooled H2
                    //    connection, and dropping the resolver tears it down promptly.
                    let recovered = h2_resolver
                        .resolve(
                            ResolveRequest::new("status503.doh.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(
                        recovered,
                        vec!["192.0.2.55:443".parse::<SocketAddr>().unwrap()]
                    );
                    assert_eq!(
                        huge_h2.accepted_connections(),
                        h2_accepted_before_cancel,
                        "healthy query after RST_STREAM cancellations must reuse pooled H2 conn"
                    );

                    let h2_accepted_total = huge_h2.accepted_connections();
                    drop(h2_resolver);
                    drop(failover_resolver);
                    let close_deadline = Instant::now() + Duration::from_secs(5);
                    while huge_h2.closed_connections() < h2_accepted_total
                        && Instant::now() < close_deadline
                    {
                        // Yield to the active async runtime (never block a single-threaded
                        // completion runtime like compio with `std::thread::sleep`).
                        $runtime::sleep(Duration::from_millis(5)).await;
                    }
                    assert!(
                        huge_h2.closed_connections() >= h2_accepted_total,
                        "dropping DoH resolvers must close all pooled H2 connections promptly ({}/{})",
                        huge_h2.closed_connections(),
                        h2_accepted_total
                    );

                    // Stalled TLS handshake bounded by deadline.
                    let hs_start = Instant::now();
                    let hs_err = DnsResolver::builder().config(
                        DnsConfig::from_name_servers([NameServer::doh(
                            stalled_hs.addr(),
                            "https://slow.doh.test/dns-query",
                        )
                        .unwrap()])
                        .with_lookup_order([LookupSource::Dns])
                        .with_timeout(Duration::from_secs(5))
                        .with_attempts(1)
                        .with_cache_max_entries(0),
                    ).tls(stalled_hs.trusted_connector()).build().unwrap()
                    .resolve(
                        ResolveRequest::new("hang-hs.doh.test.", 443)
                            .with_address_family(AddressFamily::Ipv4Only)
                            .with_timeout(Some(Duration::from_millis(80))),
                    )
                    .drive::<$runtime>()
                    .await
                    .unwrap_err();
                    assert!(matches!(hs_err, AioductError::Timeout));
                    assert!(hs_start.elapsed() < Duration::from_secs(5));
                })
                .unwrap();

                assert_doh_oversized_stream_oracle(bad_h1.streamed_chunks_sent(), STREAM_CHUNK_COUNT);
                assert_doh_oversized_stream_oracle(
                    huge_h2.streamed_chunks_sent(),
                    STREAM_CHUNK_COUNT,
                );
            }

            #[test]
            fn doh_end_to_end_http_request_and_builder_validation() {
                // Constructor validation on HttpEngineBuilder::dns_over_https.
                assert!(
                    Client::builder()
                        .dns_over_https(IpAddr::V4(Ipv4Addr::UNSPECIFIED), "cloudflare-dns.com")
                        .is_err()
                );
                assert!(
                    Client::builder()
                        .dns_over_https(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), "")
                        .is_err()
                );
                assert!(
                    Client::builder()
                        .dns_over_https(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), "bad/path")
                        .is_err()
                );
                let _valid_v4 = Client::builder()
                    .dns_over_https(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), "cloudflare-dns.com")
                    .unwrap()
                    .build()
                    .unwrap();
                let _valid_v6_literal = Client::builder()
                    .dns_over_https(
                        "2606:4700:4700::1111".parse().unwrap(),
                        "2606:4700:4700::1111",
                    )
                    .unwrap()
                    .build()
                    .unwrap();

                let origin = H1Server::spawn(hello);
                let origin_port = origin.addr.port();

                let doh = MockDohServer::spawn(
                    &["resolver.doh.test"],
                    DohAlpnMode::Http2AndHttp1,
                    |req| match (req.query.qname_lower.as_str(), req.query.qtype) {
                        ("service.doh.test.", TYPE_A) => {
                            MockDohReply::ok(MockReply::noerror(vec![MockRecord::A {
                                name: "service.doh.test.".to_owned(),
                                ttl: 60,
                                ip: Ipv4Addr::LOCALHOST,
                            }]))
                        }
                        ("service.doh.test.", TYPE_AAAA) => {
                            MockDohReply::ok(MockReply::nodata_with_soa("doh.test.", 60))
                        }
                        _ => MockDohReply::ok(MockReply::nxdomain_with_soa("doh.test.", 60)),
                    },
                );

                let resolver = DnsResolver::builder().config(
                    DnsConfig::from_name_servers([NameServer::doh(
                        doh.addr(),
                        "https://resolver.doh.test/dns-query",
                    )
                    .unwrap()])
                    .with_lookup_order([LookupSource::Dns])
                    .with_timeout(Duration::from_secs(3))
                    .with_attempts(1),
                ).tls(doh.trusted_connector()).build().unwrap();

                let client = Client::builder()
                    .resolver(resolver)
                    .timeout(Duration::from_secs(5))
                    .build()
                    .unwrap();

                $runtime::block_on(async {
                    let resp = client
                        .get(&format!("http://service.doh.test:{origin_port}/hello"))
                        .unwrap()
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(resp.status(), StatusCode::OK);
                    assert_eq!(resp.text().await.unwrap(), "hello aioduct");
                })
                .unwrap();

                assert_doh_request_oracle(
                    &doh.requests(),
                    Version::HTTP_2,
                    "resolver.doh.test",
                    "/dns-query",
                );
            }

            #[test]
            fn doh_http2_multiplexing_goaway_rst_stream_and_http1_keepalive_reuse() {
                // 1. HTTP/2 multiplexing: concurrent dual-stack + 2-hop CNAME + follow-up +
                //    single-stream RST_STREAM isolation all share 1 TLS + H2 connection.
                let aaaa_gate = ReplyGate::new();
                let aaaa_gate_bg = aaaa_gate.clone();
                let h2_server = MockDohServer::spawn(
                    &["mux.doh.test"],
                    DohAlpnMode::Http2Only,
                    move |req| match (req.query.qname_lower.as_str(), req.query.qtype) {
                        ("dual.mux.test.", TYPE_AAAA) => {
                            MockDohReply::ok(
                                MockReply::noerror(vec![MockRecord::Aaaa {
                                    name: "dual.mux.test.".to_owned(),
                                    ttl: 60,
                                    ip: "2001:db8::95".parse::<Ipv6Addr>().unwrap(),
                                }])
                                .with_gate(aaaa_gate_bg.clone()),
                            )
                        }
                        ("dual.mux.test.", TYPE_A) => {
                            MockDohReply::ok(MockReply::noerror(vec![MockRecord::A {
                                name: "dual.mux.test.".to_owned(),
                                ttl: 60,
                                ip: Ipv4Addr::new(192, 0, 2, 95),
                            }]))
                        }
                        ("hop1.mux.test.", TYPE_A) => {
                            MockDohReply::ok(MockReply::noerror(vec![MockRecord::Cname {
                                name: "hop1.mux.test.".to_owned(),
                                ttl: 60,
                                target: "hop2.mux.test.".to_owned(),
                            }]))
                        }
                        ("hop2.mux.test.", TYPE_A) => {
                            MockDohReply::ok(MockReply::noerror(vec![MockRecord::A {
                                name: "hop2.mux.test.".to_owned(),
                                ttl: 60,
                                ip: Ipv4Addr::new(192, 0, 2, 96),
                            }]))
                        }
                        ("rst.mux.test.", TYPE_A) => MockDohReply::ResetStream,
                        ("after-rst.mux.test.", TYPE_A) => {
                            MockDohReply::ok(MockReply::noerror(vec![MockRecord::A {
                                name: "after-rst.mux.test.".to_owned(),
                                ttl: 60,
                                ip: Ipv4Addr::new(192, 0, 2, 97),
                            }]))
                        }
                        _ => MockDohReply::ok(MockReply::nxdomain_with_soa("mux.test.", 30)),
                    },
                );

                // 2. HTTP/2 GOAWAY while an active stream is in flight: the active stream
                //    finishes cleanly on Conn #1 while subsequent queries rebuild Conn #2.
                let goaway_gate = ReplyGate::new();
                let inflight_gate = ReplyGate::new();
                let inflight_gate_bg = inflight_gate.clone();
                let goaway_server = MockDohServer::spawn_with_hooks(
                    &["goaway.doh.test"],
                    DohAlpnMode::Http2Only,
                    DohServerHooks {
                        first_conn_goaway_gate: Some(goaway_gate.clone()),
                        first_conn_abrupt_drop_gate: None,
                    },
                    move |req| match (req.query.qname_lower.as_str(), req.query.qtype) {
                        ("inflight.goaway.test.", TYPE_A) => {
                            MockDohReply::ok(
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "inflight.goaway.test.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::new(198, 51, 100, 91),
                                }])
                                .with_gate(inflight_gate_bg.clone()),
                            )
                        }
                        ("after.goaway.test.", TYPE_A) => {
                            MockDohReply::ok(MockReply::noerror(vec![MockRecord::A {
                                name: "after.goaway.test.".to_owned(),
                                ttl: 60,
                                ip: Ipv4Addr::new(198, 51, 100, 92),
                            }]))
                        }
                        _ => MockDohReply::ok(MockReply::nxdomain_with_soa("goaway.test.", 30)),
                    },
                );

                // 3. HTTP/1.1 keep-alive reuse + `Connection: close` respect.
                let h1_server = MockDohServer::spawn(
                    &["h1keep.doh.test"],
                    DohAlpnMode::Http1Only,
                    |req| match (req.query.qname_lower.as_str(), req.query.qtype) {
                        ("hop1.h1.test.", TYPE_A) => {
                            MockDohReply::ok(MockReply::noerror(vec![MockRecord::Cname {
                                name: "hop1.h1.test.".to_owned(),
                                ttl: 60,
                                target: "hop2.h1.test.".to_owned(),
                            }]))
                        }
                        ("hop2.h1.test.", TYPE_A) => {
                            MockDohReply::ok(MockReply::noerror(vec![MockRecord::A {
                                name: "hop2.h1.test.".to_owned(),
                                ttl: 60,
                                ip: Ipv4Addr::new(203, 0, 113, 91),
                            }]))
                        }
                        ("close.h1.test.", TYPE_A) => {
                            MockDohReply::ok(MockReply::noerror(vec![MockRecord::A {
                                name: "close.h1.test.".to_owned(),
                                ttl: 60,
                                ip: Ipv4Addr::new(203, 0, 113, 92),
                            }]))
                            .with_connection_close()
                        }
                        ("after-close.h1.test.", TYPE_A) => {
                            MockDohReply::ok(MockReply::noerror(vec![MockRecord::A {
                                name: "after-close.h1.test.".to_owned(),
                                ttl: 60,
                                ip: Ipv4Addr::new(203, 0, 113, 93),
                            }]))
                        }
                        _ => MockDohReply::ok(MockReply::nxdomain_with_soa("h1.test.", 30)),
                    },
                );

                // 4. HTTP/1.1 abrupt idle close transparent 1-shot retry.
                let h1_drop_gate = ReplyGate::new();
                let h1_abrupt = MockDohServer::spawn_with_hooks(
                    &["h1abrupt.doh.test"],
                    DohAlpnMode::Http1Only,
                    DohServerHooks {
                        first_conn_goaway_gate: None,
                        first_conn_abrupt_drop_gate: Some(h1_drop_gate.clone()),
                    },
                    |req| match (req.query.qname_lower.as_str(), req.query.qtype) {
                        ("first.abrupt.test.", TYPE_A) => {
                            MockDohReply::ok(MockReply::noerror(vec![MockRecord::A {
                                name: "first.abrupt.test.".to_owned(),
                                ttl: 60,
                                ip: Ipv4Addr::new(203, 0, 113, 94),
                            }]))
                        }
                        ("second.abrupt.test.", TYPE_A) => {
                            MockDohReply::ok(MockReply::noerror(vec![MockRecord::A {
                                name: "second.abrupt.test.".to_owned(),
                                ttl: 60,
                                ip: Ipv4Addr::new(203, 0, 113, 95),
                            }]))
                        }
                        _ => MockDohReply::ok(MockReply::nxdomain_with_soa("abrupt.test.", 30)),
                    },
                );

                let make_resolver = |server: &MockDohServer, host: &str| {
                    DnsResolver::builder().config(
                        DnsConfig::from_name_servers([NameServer::doh(
                            server.addr(),
                            format!("https://{host}/dns-query"),
                        )
                        .unwrap()])
                        .with_lookup_order([LookupSource::Dns])
                        .with_timeout(Duration::from_secs(3))
                        .with_attempts(1)
                        .with_cache_max_entries(0),
                    ).tls(server.trusted_connector()).build().unwrap()
                };

                let h2_resolver = make_resolver(&h2_server, "mux.doh.test");
                let goaway_resolver = make_resolver(&goaway_server, "goaway.doh.test");
                let h1_resolver = make_resolver(&h1_server, "h1keep.doh.test");
                let h1_abrupt_resolver = make_resolver(&h1_abrupt, "h1abrupt.doh.test");

                $runtime::block_on(async {
                    // 1a. Concurrent dual-stack over 1 HTTP/2 connection.
                    let mut stream = h2_resolver
                        .resolve_endpoints(endpoint_query("dual.mux.test."))
                        .drive::<$runtime>();
                    let first = stream.next().await.unwrap().unwrap();
                    assert!(matches!(
                        first.outcome,
                        EndpointOutcome::Addresses(ref addrs)
                            if addrs == &["192.0.2.95:8443".parse::<SocketAddr>().unwrap()]
                    ));
                    let wait_deadline = Instant::now() + Duration::from_secs(3);
                    while h2_server.requests().len() < 2 && Instant::now() < wait_deadline {
                        $runtime::sleep(Duration::from_millis(5)).await;
                    }
                    assert!(h2_server.requests().len() >= 2);
                    aaaa_gate.open();
                    let second = stream.next().await.unwrap().unwrap();
                    assert!(matches!(
                        second.outcome,
                        EndpointOutcome::Addresses(ref addrs)
                            if addrs == &["[2001:db8::95]:8443".parse::<SocketAddr>().unwrap()]
                    ));
                    assert!(stream.next().await.is_none());

                    // 1b. Two-hop CNAME chain on the same H2 connection.
                    let hop = h2_resolver
                        .resolve(
                            ResolveRequest::new("hop1.mux.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(hop, vec!["192.0.2.96:443".parse::<SocketAddr>().unwrap()]);

                    // 1c. Single-stream RST_STREAM fails cleanly without killing the H2 conn.
                    let rst_err = h2_resolver
                        .resolve(
                            ResolveRequest::new("rst.mux.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap_err();
                    assert!(
                        !rst_err.is_timeout(),
                        "single-stream RST_STREAM must fail immediately, got {rst_err:?}"
                    );

                    // 1d. Follow-up query still reuses the exact same H2 connection.
                    let after_rst = h2_resolver
                        .resolve(
                            ResolveRequest::new("after-rst.mux.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(
                        after_rst,
                        vec!["192.0.2.97:443".parse::<SocketAddr>().unwrap()]
                    );
                    assert_eq!(
                        h2_server.accepted_connections(),
                        1,
                        "dual-stack, CNAME chain, RST_STREAM, and follow-up DoH H2 lookups must reuse 1 connection"
                    );
                    //= references/rfc/rfc8484.txt#section-5.2
                    //= type=test
                    //# HTTP/2 [RFC7540] is the minimum RECOMMENDED version of HTTP for use
                    //# with DoH.

                    // 2. GOAWAY while an active stream is in flight: fire a
                    //    concurrent query AFTER GOAWAY while `inflight.goaway.test.`
                    //    is still draining to prove Conn #1 drains cleanly while
                    //    Conn #2 is rebuilt in parallel.
                    let inflight_fut = std::pin::pin!(
                        goaway_resolver
                            .resolve(
                                ResolveRequest::new("inflight.goaway.test.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                    );
                    let trigger_and_concurrent_fut = std::pin::pin!(async {
                        let deadline = Instant::now() + Duration::from_secs(3);
                        while goaway_server.requests().is_empty() && Instant::now() < deadline {
                            $runtime::sleep(Duration::from_millis(5)).await;
                        }
                        assert!(!goaway_server.requests().is_empty());
                        goaway_gate.open();
                        $runtime::sleep(Duration::from_millis(30)).await;
                        // Issue a new query while `inflight.goaway.test.` is still
                        // open on draining Conn #1: must rebuild Conn #2 immediately!
                        let concurrent_after = goaway_resolver
                            .resolve(
                                ResolveRequest::new("after.goaway.test.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(
                            concurrent_after,
                            vec!["198.51.100.92:443".parse::<SocketAddr>().unwrap()]
                        );
                        inflight_gate.open();
                    });
                    let (inflight_res, ()) =
                        futures_util::future::join(inflight_fut, trigger_and_concurrent_fut).await;
                    assert_eq!(
                        inflight_res.unwrap(),
                        vec!["198.51.100.91:443".parse::<SocketAddr>().unwrap()]
                    );
                    let close_deadline = Instant::now() + Duration::from_secs(3);
                    while goaway_server.closed_connections() < 1 && Instant::now() < close_deadline {
                        $runtime::sleep(Duration::from_millis(5)).await;
                    }
                    assert!(
                        goaway_server.closed_connections() >= 1,
                        "draining GOAWAY Conn #1 must close promptly after inflight stream completes"
                    );
                    let follow_up_after = goaway_resolver
                        .resolve(
                            ResolveRequest::new("after.goaway.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(
                        follow_up_after,
                        vec!["198.51.100.92:443".parse::<SocketAddr>().unwrap()]
                    );
                    assert_eq!(
                        goaway_server.accepted_connections(),
                        2,
                        "GOAWAY must retire Conn #1 and seamlessly reuse rebuilt Conn #2"
                    );

                    // 3. HTTP/1.1 keep-alive reuse across 2-hop CNAME + `Connection: close`.
                    let h1_hop = h1_resolver
                        .resolve(
                            ResolveRequest::new("hop1.h1.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(h1_hop, vec!["203.0.113.91:443".parse::<SocketAddr>().unwrap()]);
                    assert_eq!(
                        h1_server.accepted_connections(),
                        1,
                        "HTTP/1.1 DoH split CNAME chain must reuse 1 keep-alive connection"
                    );
                    let h1_close = h1_resolver
                        .resolve(
                            ResolveRequest::new("close.h1.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(h1_close, vec!["203.0.113.92:443".parse::<SocketAddr>().unwrap()]);
                    assert_eq!(h1_server.accepted_connections(), 1);
                    let h1_after_close = h1_resolver
                        .resolve(
                            ResolveRequest::new("after-close.h1.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(
                        h1_after_close,
                        vec!["203.0.113.93:443".parse::<SocketAddr>().unwrap()]
                    );
                    assert_eq!(
                        h1_server.accepted_connections(),
                        2,
                        "Connection: close must discard H1 socket so next query opens Conn #2"
                    );

                    // 4. HTTP/1.1 abrupt idle close transparently retries once on a fresh socket.
                    let first_abrupt = h1_abrupt_resolver
                        .resolve(
                            ResolveRequest::new("first.abrupt.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(
                        first_abrupt,
                        vec!["203.0.113.94:443".parse::<SocketAddr>().unwrap()]
                    );
                    assert_eq!(h1_abrupt.accepted_connections(), 1);
                    h1_drop_gate.open();
                    let drop_deadline = Instant::now() + Duration::from_secs(3);
                    while h1_abrupt.closed_connections() < 1 && Instant::now() < drop_deadline {
                        $runtime::sleep(Duration::from_millis(5)).await;
                    }
                    assert!(h1_abrupt.closed_connections() >= 1);
                    let second_abrupt = h1_abrupt_resolver
                        .resolve(
                            ResolveRequest::new("second.abrupt.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(
                        second_abrupt,
                        vec!["203.0.113.95:443".parse::<SocketAddr>().unwrap()]
                    );
                    assert_eq!(h1_abrupt.accepted_connections(), 2);
                })
                .unwrap();
            }
        }
    };
}

#[cfg(feature = "doq")]
macro_rules! doq_contract_mod {
    ($runtime:ident, $client:ident) => {
        pub(super) mod doq {
            use std::collections::HashSet;
            use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
            use std::sync::Arc;
            use std::sync::atomic::{AtomicUsize, Ordering};
            use std::time::{Duration, Instant};

            use aioduct::dns::{
                DnsConfig, DnsError, DnsQuicKind, DnsResolver, DnsTlsKind, LookupSource, NameServer,
            };
            use aioduct::runtime::$runtime;
            use aioduct::tls::{Certificate, RustlsConnector};
            use aioduct::{
                AddressFamily, AioductError, EndpointOutcome, Resolve, ResolveRequest,
                RuntimeCompletion, ServiceBindingQuery, $client as Client,
            };
            use aioduct_test_server::h1::{H1Server, hello};
            use futures_util::StreamExt;
            use futures_util::future::join;
            use http::StatusCode;

            use super::super::super::super::mock_server::{
                MockRecord, MockReply, ReplyGate, TYPE_A, TYPE_AAAA, TYPE_HTTPS,
                encode_alpn_param_value, encode_svc_param_wire,
            };
            use super::super::super::super::mock_tls_server::{
                DoqAlpnMode, DoqDelivery, MockDoqReply, MockDoqServer,
            };
            use super::super::super::{
                assert_doq_cancellation_oracle, assert_doq_happy_oracle,
                assert_doq_protocol_abort_oracle, endpoint_query,
            };

            fn doq_resolver(server: &MockDoqServer, host: &str) -> DnsResolver {
                DnsResolver::builder()
                    .config(
                        DnsConfig::from_name_servers([
                            NameServer::doq(server.addr(), host).unwrap(),
                        ])
                        .with_lookup_order([LookupSource::Dns])
                        .with_timeout(Duration::from_secs(3))
                        .with_attempts(1)
                        .with_cache_max_entries(0),
                    )
                    .tls(server.trusted_connector())
                    .build()
                    .unwrap()
            }

            #[test]
            fn doq_happy_path_a_aaaa_cname_nxdomain_discovery_padding_and_split_chunks() {
                let origin = H1Server::spawn(hello);
                let origin_port = origin.addr.port();

                let server =
                    MockDoqServer::spawn(&["doq.example.test"], DoqAlpnMode::Doq, |entry| {
                        match (entry.query.qname_lower.as_str(), entry.query.qtype) {
                            ("dual.doq.test.", TYPE_A) => {
                                MockDoqReply::ok(MockReply::noerror(vec![MockRecord::A {
                                    name: "dual.doq.test.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::new(192, 0, 2, 40),
                                }]))
                                .with_delivery(DoqDelivery::SplitChunks)
                            }
                            ("dual.doq.test.", TYPE_AAAA) => {
                                //= references/rfc/rfc7830.txt#section-3
                                //= type=test
                                //# PADDING
                                //# octets of any value MUST be accepted in the messages received.
                                MockDoqReply::ok(
                                    MockReply::noerror(vec![MockRecord::Aaaa {
                                        name: "dual.doq.test.".to_owned(),
                                        ttl: 60,
                                        ip: "2001:db8::40".parse::<Ipv6Addr>().unwrap(),
                                    }])
                                    .with_edns_padding_bytes(vec![0xAB; 32]),
                                )
                            }
                            ("alias.doq.test.", TYPE_A) => MockDoqReply::ok(MockReply::noerror(
                                vec![
                                    MockRecord::Cname {
                                        name: "alias.doq.test.".to_owned(),
                                        ttl: 60,
                                        target: "target.doq.test.".to_owned(),
                                    },
                                    MockRecord::A {
                                        name: "target.doq.test.".to_owned(),
                                        ttl: 60,
                                        ip: Ipv4Addr::new(198, 51, 100, 40),
                                    },
                                ],
                            )),
                            ("svc.doq.test.", TYPE_HTTPS) => {
                                let mut params = Vec::new();
                                encode_svc_param_wire(
                                    1,
                                    &encode_alpn_param_value(&[b"h3", b"h2"]),
                                    &mut params,
                                );
                                let mut reply = MockReply::noerror(vec![MockRecord::https_alias(
                                    "svc.doq.test.",
                                    60,
                                    "edge.doq.test.",
                                )]);
                                reply.additionals = vec![
                                    MockRecord::https_service(
                                        "edge.doq.test.",
                                        60,
                                        1,
                                        ".",
                                        params,
                                    ),
                                    MockRecord::A {
                                        name: "edge.doq.test.".to_owned(),
                                        ttl: 60,
                                        ip: Ipv4Addr::new(192, 0, 2, 45),
                                    },
                                ];
                                MockDoqReply::ok(reply)
                            }
                            ("service.doq.test.", TYPE_A) => {
                                MockDoqReply::ok(MockReply::noerror(vec![MockRecord::A {
                                    name: "service.doq.test.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }]))
                            }
                            ("service.doq.test.", TYPE_AAAA) => {
                                MockDoqReply::ok(MockReply::nodata_with_soa("doq.test.", 60))
                            }
                            _ => MockDoqReply::ok(MockReply::nxdomain_with_soa("doq.test.", 30)),
                        }
                    });

                let ns = NameServer::doq(server.addr(), "doq.example.test").unwrap();
                assert!(ns.is_doq());
                assert!(!ns.is_dot());
                assert!(!ns.is_doh());
                assert_eq!(ns.tls_server_name(), Some("doq.example.test"));

                let cfg = DnsConfig::from_name_servers([ns])
                    .with_lookup_order([LookupSource::Dns])
                    .with_timeout(Duration::from_secs(3))
                    .with_attempts(1)
                    .with_cache_max_entries(0);
                let resolver = DnsResolver::builder()
                    .config(cfg)
                    .tls(server.trusted_connector())
                    .build()
                    .unwrap();

                let client = Client::builder()
                    .resolver(resolver.clone())
                    .timeout(Duration::from_secs(5))
                    .build()
                    .unwrap();

                $runtime::block_on(async {
                    // Dual-stack A + AAAA (A delivered in split QUIC stream chunks).
                    let addrs = resolver
                        .resolve(
                            ResolveRequest::new("dual.doq.test.", 443)
                                .with_address_family(AddressFamily::PreferIpv4),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(
                        addrs,
                        vec![
                            "192.0.2.40:443".parse::<SocketAddr>().unwrap(),
                            "[2001:db8::40]:443".parse::<SocketAddr>().unwrap(),
                        ]
                    );

                    // CNAME chain.
                    let alias_addrs = resolver
                        .resolve(
                            ResolveRequest::new("alias.doq.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(
                        alias_addrs,
                        vec!["198.51.100.40:443".parse::<SocketAddr>().unwrap()]
                    );

                    // Streaming endpoint discovery emits Addresses + NxDomain.
                    let mut stream = resolver
                        .resolve_endpoints(endpoint_query("dual.doq.test."))
                        .drive::<$runtime>();
                    let mut saw_v4 = false;
                    let mut saw_v6 = false;
                    while let Some(item) = stream.next().await {
                        if let EndpointOutcome::Addresses(found) = item.unwrap().outcome {
                            for addr in found {
                                if addr.is_ipv4() {
                                    saw_v4 = true;
                                } else {
                                    saw_v6 = true;
                                }
                            }
                        }
                    }
                    assert!(saw_v4 && saw_v6);

                    let mut nx_stream = resolver
                        .resolve_endpoints(endpoint_query("missing.doq.test."))
                        .drive::<$runtime>();
                    let mut saw_nx = false;
                    while let Some(item) = nx_stream.next().await {
                        if matches!(item.unwrap().outcome, EndpointOutcome::NxDomain) {
                            saw_nx = true;
                        }
                    }
                    assert!(saw_nx);

                    // RFC 9460 HTTPS service binding over DoQ.
                    let binding = resolver
                        .resolve_service_binding(ServiceBindingQuery::https("svc.doq.test.", 443))
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(binding.alias_target.as_deref(), Some("edge.doq.test."));
                    assert_eq!(binding.endpoints.len(), 1);
                    assert_eq!(binding.endpoints[0].target, "edge.doq.test.");
                    assert_eq!(
                        binding.endpoints[0].alpn,
                        vec![b"h3".to_vec(), b"h2".to_vec()]
                    );
                    assert_eq!(
                        binding.additional_addresses_for("edge.doq.test."),
                        &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 45))]
                    );

                    // End-to-end HTTP request through HttpEngine using DoQ resolver.
                    let resp = client
                        .get(&format!("http://service.doq.test:{origin_port}/hello"))
                        .unwrap()
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(resp.status(), StatusCode::OK);
                    assert_eq!(resp.text().await.unwrap(), "hello aioduct");
                })
                .unwrap();

                let queries = server.queries();
                assert_doq_happy_oracle(&queries, "doq.example.test");
                assert_eq!(
                    server.accepted_connections(),
                    1,
                    "all DoQ queries in one runtime scope must reuse a single pooled QUIC connection"
                );
                let unique_stream_ids: HashSet<u64> =
                    queries.iter().map(|q| q.stream_id).collect();
                assert_eq!(
                    unique_stream_ids.len(),
                    queries.len(),
                    "each DoQ query must open a distinct client-initiated bidirectional QUIC stream"
                );
            }

            #[test]
            fn doq_multiplexing_dial_coalescing_out_of_order_and_stale_retry() {
                let slow_gate = ReplyGate::new();
                let gate_bg = slow_gate.clone();
                let mux_server =
                    MockDoqServer::spawn(&["mux.doq.test"], DoqAlpnMode::Doq, move |entry| {
                        match (entry.query.qname_lower.as_str(), entry.query.qtype) {
                            ("slow.mux.doq.test.", TYPE_A) => MockDoqReply::ok(
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "slow.mux.doq.test.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::new(192, 0, 2, 41),
                                }])
                                .with_gate(gate_bg.clone()),
                            ),
                            ("fast.mux.doq.test.", TYPE_A) => {
                                MockDoqReply::ok(MockReply::noerror(vec![MockRecord::A {
                                    name: "fast.mux.doq.test.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::new(192, 0, 2, 42),
                                }]))
                            }
                            _ => MockDoqReply::ok(MockReply::nxdomain_with_soa("doq.test.", 30)),
                        }
                    });

                let mux_resolver = doq_resolver(&mux_server, "mux.doq.test");

                // Server that gracefully closes with DOQ_NO_ERROR after answering query #1
                // so query #2 exercises stale-connection transparent 1-shot retry.
                let query_seq = Arc::new(AtomicUsize::new(0));
                let seq_bg = Arc::clone(&query_seq);
                let idle_close_server = MockDoqServer::spawn(
                    &["retry.doq.test"],
                    DoqAlpnMode::Doq,
                    move |entry| {
                        let n = seq_bg.fetch_add(1, Ordering::SeqCst);
                        let reply = MockDoqReply::ok(MockReply::noerror(vec![MockRecord::A {
                            name: entry.query.qname_lower.clone(),
                            ttl: 60,
                            ip: Ipv4Addr::new(192, 0, 2, 43 + n as u8),
                        }]));
                        if n == 0 {
                            reply.with_close_conn_after(DnsQuicKind::DOQ_NO_ERROR)
                        } else {
                            reply
                        }
                    },
                );
                let retry_resolver = doq_resolver(&idle_close_server, "retry.doq.test");

                $runtime::block_on(async {
                    // 1. Concurrent cold-start queries coalesce onto 1 QUIC dial and
                    //    complete out-of-order without HOL blocking.
                    let slow_fut = mux_resolver
                        .resolve(
                            ResolveRequest::new("slow.mux.doq.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>();
                    let fast_fut = async {
                        let res = mux_resolver
                            .resolve(
                                ResolveRequest::new("fast.mux.doq.test.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        // Wait until server sees slow query in flight alongside fast,
                        // then release gate once fast completes cleanly before slow.
                        let deadline = Instant::now() + Duration::from_secs(2);
                        while mux_server.queries().len() < 2 && Instant::now() < deadline {
                            $runtime::sleep(Duration::from_millis(5)).await;
                        }
                        slow_gate.open();
                        res
                    };
                    let (slow_res, fast_res) = join(slow_fut, fast_fut).await;
                    assert_eq!(
                        slow_res.unwrap(),
                        vec!["192.0.2.41:443".parse::<SocketAddr>().unwrap()]
                    );
                    assert_eq!(
                        fast_res,
                        vec!["192.0.2.42:443".parse::<SocketAddr>().unwrap()]
                    );
                    assert_eq!(
                        mux_server.accepted_connections(),
                        1,
                        "concurrent cold-start DoQ lookups must coalesce onto 1 QUIC handshake"
                    );
                    assert!(
                        mux_server.max_concurrent_streams() >= 2,
                        "expected at least 2 concurrent DoQ streams, observed {}",
                        mux_server.max_concurrent_streams()
                    );

                    // 2. Graceful server CONNECTION_CLOSE(DOQ_NO_ERROR) triggers transparent
                    //    reconnection for subsequent queries.
                    let first = retry_resolver
                        .resolve(
                            ResolveRequest::new("first.retry.doq.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(first, vec!["192.0.2.43:443".parse::<SocketAddr>().unwrap()]);
                    assert_eq!(idle_close_server.accepted_connections(), 1);

                    // Wait for the server's graceful close to take effect.
                    let close_deadline = Instant::now() + Duration::from_secs(2);
                    while idle_close_server.closed_connections() < 1
                        && Instant::now() < close_deadline
                    {
                        $runtime::sleep(Duration::from_millis(5)).await;
                    }

                    let second = retry_resolver
                        .resolve(
                            ResolveRequest::new("second.retry.doq.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(second, vec!["192.0.2.44:443".parse::<SocketAddr>().unwrap()]);
                    assert_eq!(idle_close_server.accepted_connections(), 2);
                })
                .unwrap();
            }

            #[test]
            fn doq_stream_cancellation_sends_stop_sending_without_breaking_sibling_streams() {
                let server =
                    MockDoqServer::spawn(&["cancel.doq.test"], DoqAlpnMode::Doq, |entry| {
                        match (entry.query.qname_lower.as_str(), entry.query.qtype) {
                            ("dangling.doq.test.", _) => {
                                MockDoqReply::ok(MockReply::noerror(vec![]))
                                    .with_delivery(DoqDelivery::DanglingNoFin)
                            }
                            ("sibling.doq.test.", TYPE_A) => {
                                MockDoqReply::ok(MockReply::noerror(vec![MockRecord::A {
                                    name: "sibling.doq.test.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::new(192, 0, 2, 46),
                                }]))
                            }
                            _ => MockDoqReply::ok(MockReply::nxdomain_with_soa("doq.test.", 30)),
                        }
                    });

                let resolver = doq_resolver(&server, "cancel.doq.test");

                $runtime::block_on(async {
                    // Warm connection #1.
                    let warm = resolver
                        .resolve(
                            ResolveRequest::new("sibling.doq.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(warm, vec!["192.0.2.46:443".parse::<SocketAddr>().unwrap()]);
                    assert_eq!(server.accepted_connections(), 1);

                    // Time out a dangling stream on the pooled connection.
                    let err = resolver
                        .resolve(
                            ResolveRequest::new("dangling.doq.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only)
                                .with_timeout(Some(Duration::from_millis(120))),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap_err();
                    assert!(err.is_timeout(), "expected timeout, got {err:?}");

                    // Subsequent query MUST still succeed on the SAME QUIC connection!
                    let after = resolver
                        .resolve(
                            ResolveRequest::new("sibling.doq.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(after, vec!["192.0.2.46:443".parse::<SocketAddr>().unwrap()]);
                    assert_eq!(
                        server.accepted_connections(),
                        1,
                        "cancelling one DoQ stream must not close or taint the pooled QUIC connection"
                    );
                })
                .unwrap();

                assert_doq_cancellation_oracle(server.wait_for_stop_sending_code(
                    DnsQuicKind::DOQ_REQUEST_CANCELLED,
                    Duration::from_secs(3),
                ));
            }

            #[test]
            fn doq_tls_verification_alpn_strictness_port_53_and_builder_validation() {
                // 1. RFC 9250 §4.1.1: port 53 forbidden on NameServer::doq.
                //= references/rfc/rfc9250.txt#section-4.1.1
                //= type=test
                //# DoQ connections MUST NOT use UDP port 53.
                let port53_err =
                    NameServer::doq("1.1.1.1:53".parse().unwrap(), "one.one.one.one").unwrap_err();
                assert!(
                    matches!(port53_err, AioductError::InvalidUrl(_)),
                    "expected InvalidUrl for DoQ port 53, got {port53_err:?}"
                );
                assert!(port53_err.to_string().contains("53"));

                // 2. HttpEngineBuilder::dns_over_quic input validation.
                assert!(
                    Client::builder()
                        .dns_over_quic(IpAddr::V4(Ipv4Addr::UNSPECIFIED), "dns.google")
                        .is_err()
                );
                assert!(
                    Client::builder()
                        .dns_over_quic(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), "")
                        .is_err()
                );
                assert!(
                    Client::builder()
                        .dns_over_quic(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), "bad/host")
                        .is_err()
                );
                let _valid_v4 = Client::builder()
                    .dns_over_quic(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), "one.one.one.one")
                    .unwrap()
                    .build()
                    .unwrap();
                let _valid_v6 = Client::builder()
                    .dns_over_quic("2606:4700:4700::1111".parse().unwrap(), "one.one.one.one")
                    .unwrap()
                    .build()
                    .unwrap();

                let server =
                    MockDoqServer::spawn(&["strict.doq.test"], DoqAlpnMode::Doq, |_| {
                        MockDoqReply::ok(MockReply::noerror(vec![MockRecord::A {
                            name: "secure.doq.test.".to_owned(),
                            ttl: 60,
                            ip: Ipv4Addr::new(192, 0, 2, 47),
                        }]))
                    });
                let wrong_h2 =
                    MockDoqServer::spawn(&["strict.doq.test"], DoqAlpnMode::WrongH2, |_| {
                        MockDoqReply::ok(MockReply::noerror(vec![]))
                    });
                let wrong_dot =
                    MockDoqServer::spawn(&["strict.doq.test"], DoqAlpnMode::WrongDot, |_| {
                        MockDoqReply::ok(MockReply::noerror(vec![]))
                    });
                let no_alpn =
                    MockDoqServer::spawn(&["strict.doq.test"], DoqAlpnMode::None, |_| {
                        MockDoqReply::ok(MockReply::noerror(vec![]))
                    });

                $runtime::block_on(async {
                    // 3. Untrusted self-signed cert fails TLS verification with zero queries sent.
                    let untrusted = DnsResolver::from_config(
                        DnsConfig::from_name_servers([NameServer::doq(
                            server.addr(),
                            "strict.doq.test",
                        )
                        .unwrap()])
                        .with_lookup_order([LookupSource::Dns])
                        .with_timeout(Duration::from_secs(3))
                        .with_attempts(1)
                        .with_cache_max_entries(0),
                    );
                    let err = untrusted
                        .resolve(
                            ResolveRequest::new("secure.doq.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap_err();
                    assert_eq!(
                        err.dns().and_then(DnsError::tls_kind),
                        Some(DnsTlsKind::Certificate),
                        "expected TLS certificate error for untrusted CA, got {err:?}"
                    );
                    assert!(server.queries().is_empty());

                    // 4. Trusted CA but wrong SNI hostname is rejected.
                    let wrong_sni = DnsResolver::builder()
                        .config(
                            DnsConfig::from_name_servers([NameServer::doq(
                                server.addr(),
                                "wrong-host.doq.test",
                            )
                            .unwrap()])
                            .with_lookup_order([LookupSource::Dns])
                            .with_timeout(Duration::from_secs(3))
                            .with_attempts(1)
                            .with_cache_max_entries(0),
                        )
                        .tls(server.trusted_connector())
                        .build()
                        .unwrap();
                    let sni_err = wrong_sni
                        .resolve(
                            ResolveRequest::new("secure.doq.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap_err();
                    assert_eq!(
                        sni_err.dns().and_then(DnsError::tls_kind),
                        Some(DnsTlsKind::Certificate),
                        "expected TLS certificate error for wrong SNI, got {sni_err:?}"
                    );
                    assert!(server.queries().is_empty());

                    // 5. Wrong or missing ALPN MUST fail with AlpnMismatch (RFC 9250 §4.1).
                    for (label, peer) in [
                        ("h2", &wrong_h2),
                        ("dot", &wrong_dot),
                        ("none", &no_alpn),
                    ] {
                        let resolver = doq_resolver(peer, "strict.doq.test");
                        let alpn_err = resolver
                            .resolve(
                                ResolveRequest::new("secure.doq.test.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap_err();
                        assert_eq!(
                            alpn_err.dns().and_then(DnsError::tls_kind),
                            Some(DnsTlsKind::AlpnMismatch),
                            "expected AlpnMismatch for server ALPN `{label}`, got {alpn_err:?}"
                        );
                        assert!(peer.queries().is_empty());
                    }
                })
                .unwrap();
            }

            #[test]
            fn doq_protocol_violations_abort_with_doq_protocol_error_and_reset_failover() {
                const DOQ_ERROR_RESERVED: u64 = 0xd098_ea5e;

                let nonzero_txid =
                    MockDoqServer::spawn(&["bad-id.doq.test"], DoqAlpnMode::Doq, |_| {
                        MockDoqReply::ok(MockReply::noerror(vec![MockRecord::A {
                            name: "bad-id.doq.test.".to_owned(),
                            ttl: 30,
                            ip: Ipv4Addr::new(192, 0, 2, 50),
                        }]))
                        .with_delivery(DoqDelivery::NonZeroMessageId(0x1234))
                    });
                let empty_fin =
                    MockDoqServer::spawn(&["empty.doq.test"], DoqAlpnMode::Doq, |_| {
                        MockDoqReply::ok(MockReply::noerror(vec![]))
                            .with_delivery(DoqDelivery::EmptyStreamFin)
                    });
                let short_frame =
                    MockDoqServer::spawn(&["short.doq.test"], DoqAlpnMode::Doq, |_| {
                        MockDoqReply::ok(MockReply::noerror(vec![]))
                            .with_delivery(DoqDelivery::ShortFrame)
                    });
                let truncated =
                    MockDoqServer::spawn(&["trunc.doq.test"], DoqAlpnMode::Doq, |_| {
                        MockDoqReply::ok(MockReply::noerror(vec![MockRecord::A {
                            name: "trunc.doq.test.".to_owned(),
                            ttl: 30,
                            ip: Ipv4Addr::new(192, 0, 2, 51),
                        }]))
                        .with_delivery(DoqDelivery::TruncatedMidFrameFin)
                    });
                let zero_len =
                    MockDoqServer::spawn(&["zero.doq.test"], DoqAlpnMode::Doq, |_| {
                        MockDoqReply::ok(MockReply::noerror(vec![]))
                            .with_delivery(DoqDelivery::ZeroLengthFrame)
                    });
                let trailing =
                    MockDoqServer::spawn(&["extra.doq.test"], DoqAlpnMode::Doq, |_| {
                        MockDoqReply::ok(MockReply::noerror(vec![MockRecord::A {
                            name: "extra.doq.test.".to_owned(),
                            ttl: 30,
                            ip: Ipv4Addr::new(192, 0, 2, 52),
                        }]))
                        .with_delivery(DoqDelivery::TrailingExtraBytes)
                    });
                let keepalive =
                    MockDoqServer::spawn(&["ka.doq.test"], DoqAlpnMode::Doq, |_| {
                        MockDoqReply::ok(
                            MockReply::noerror(vec![MockRecord::A {
                                name: "ka.doq.test.".to_owned(),
                                ttl: 30,
                                ip: Ipv4Addr::new(192, 0, 2, 53),
                            }])
                            .with_edns_tcp_keepalive(),
                        )
                    });
                let stop_sending = MockDoqServer::spawn_stop_sending(
                    &["stop.doq.test"],
                    DnsQuicKind::DOQ_REQUEST_CANCELLED,
                );
                let stop_sending_normal = MockDoqServer::spawn_stop_sending_normal_window(
                    &["stop-normal.doq.test"],
                    DnsQuicKind::DOQ_REQUEST_CANCELLED,
                );

                let reset_primary =
                    MockDoqServer::spawn(&["reset.doq.test"], DoqAlpnMode::Doq, |entry| {
                        match entry.query.qname_lower.as_str() {
                            "reset-only.doq.test." => {
                                MockDoqReply::ok(MockReply::noerror(vec![]))
                                    .with_delivery(DoqDelivery::ResetStream(
                                        DnsQuicKind::DOQ_INTERNAL_ERROR,
                                    ))
                            }
                            "reserved-reset.doq.test." => {
                                MockDoqReply::ok(MockReply::noerror(vec![]))
                                    .with_delivery(DoqDelivery::ResetStream(DOQ_ERROR_RESERVED))
                            }
                            "overload.doq.test." => {
                                MockDoqReply::ok(MockReply::noerror(vec![]))
                                    .with_delivery(DoqDelivery::CloseConnection(
                                        DnsQuicKind::DOQ_EXCESSIVE_LOAD,
                                    ))
                            }
                            _ => MockDoqReply::ok(MockReply::noerror(vec![MockRecord::A {
                                name: entry.query.qname_lower.clone(),
                                ttl: 30,
                                ip: Ipv4Addr::new(192, 0, 2, 54),
                            }])),
                        }
                    });
                let healthy_backup =
                    MockDoqServer::spawn(&["backup.doq.test"], DoqAlpnMode::Doq, |entry| {
                        MockDoqReply::ok(MockReply::noerror(vec![MockRecord::A {
                            name: entry.query.qname_lower.clone(),
                            ttl: 30,
                            ip: Ipv4Addr::new(192, 0, 2, 55),
                        }]))
                    });

                async fn wait_for_close_code_async(
                    server: &MockDoqServer,
                    expected_code: u64,
                    timeout: Duration,
                ) -> bool {
                    let deadline = Instant::now() + timeout;
                    while !server.has_close_code(expected_code) && Instant::now() < deadline {
                        $runtime::sleep(Duration::from_millis(5)).await;
                    }
                    server.has_close_code(expected_code)
                }

                $runtime::block_on(async {
                    for (label, host, server) in [
                        ("non-zero Message ID", "bad-id.doq.test", &nonzero_txid),
                        ("empty stream FIN", "empty.doq.test", &empty_fin),
                        ("short DNS header frame", "short.doq.test", &short_frame),
                        ("truncated FIN", "trunc.doq.test", &truncated),
                        ("zero-length frame", "zero.doq.test", &zero_len),
                        ("trailing extra bytes", "extra.doq.test", &trailing),
                        ("edns-tcp-keepalive", "ka.doq.test", &keepalive),
                    ] {
                        let resolver = doq_resolver(server, host);
                        let err = resolver
                            .resolve(
                                ResolveRequest::new(&format!("{host}."), 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap_err();
                        assert_eq!(
                            err.dns().and_then(DnsError::quic_kind),
                            Some(DnsQuicKind::Protocol),
                            "expected DnsQuicKind::Protocol for {label}, got {err:?}"
                        );
                        assert_doq_protocol_abort_oracle(
                            wait_for_close_code_async(
                                server,
                                DnsQuicKind::DOQ_PROTOCOL_ERROR,
                                Duration::from_secs(3),
                            )
                            .await,
                            label,
                        );
                    }

                    // Server sending STOP_SENDING while send stream is still open (exact code).
                    let stop_resolver = doq_resolver(&stop_sending, "stop.doq.test");
                    let stop_err = stop_resolver
                        .resolve(
                            ResolveRequest::new("stop.doq.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap_err();
                    assert_eq!(
                        stop_err.dns().and_then(DnsError::quic_kind),
                        Some(DnsQuicKind::StreamStopped {
                            code: Some(DnsQuicKind::DOQ_REQUEST_CANCELLED),
                        }),
                        "expected StreamStopped(Some(0x3)) for peer STOP_SENDING, got {stop_err:?}"
                    );
                    assert_doq_protocol_abort_oracle(
                        wait_for_close_code_async(
                            &stop_sending,
                            DnsQuicKind::DOQ_PROTOCOL_ERROR,
                            Duration::from_secs(3),
                        )
                        .await,
                        "peer STOP_SENDING (flow-controlled)",
                    );

                    // Server sending STOP_SENDING under normal (unclamped) QUIC stream window,
                    // even after the 128-byte query + FIN has already been ACKed (`DataRecvd`).
                    let stop_normal_resolver =
                        doq_resolver(&stop_sending_normal, "stop-normal.doq.test");
                    let stop_normal_err = stop_normal_resolver
                        .resolve(
                            ResolveRequest::new("stop-normal.doq.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap_err();
                    assert!(
                        matches!(
                            stop_normal_err.dns().and_then(DnsError::quic_kind),
                            Some(DnsQuicKind::StreamStopped { .. })
                        ),
                        "expected StreamStopped for normal-window peer STOP_SENDING, got {stop_normal_err:?}"
                    );
                    assert_doq_protocol_abort_oracle(
                        wait_for_close_code_async(
                            &stop_sending_normal,
                            DnsQuicKind::DOQ_PROTOCOL_ERROR,
                            Duration::from_secs(3),
                        )
                        .await,
                        "peer STOP_SENDING (normal window)",
                    );

                    // Peer RESET_STREAM(DOQ_INTERNAL_ERROR) abandons only that single
                    // transaction without closing the pooled QUIC connection (RFC 9250 §4.3.2).
                    let reset_resolver = doq_resolver(&reset_primary, "reset.doq.test");
                    let ok1 = reset_resolver
                        .resolve(
                            ResolveRequest::new("ok1.doq.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(ok1, vec!["192.0.2.54:443".parse::<SocketAddr>().unwrap()]);
                    assert_eq!(reset_primary.accepted_connections(), 1);

                    let reset_err = reset_resolver
                        .resolve(
                            ResolveRequest::new("reset-only.doq.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap_err();
                    //= references/rfc/rfc9250.txt#section-4.3.2
                    //= type=test
                    //# If a server is incapable of sending a DNS response due to an internal
                    //# error, it SHOULD issue a QUIC RESET_STREAM frame.  The error code
                    //# SHOULD be set to DOQ_INTERNAL_ERROR.  The corresponding DNS
                    //# transaction MUST be abandoned.
                    assert_eq!(
                        reset_err.dns().and_then(DnsError::quic_kind),
                        Some(DnsQuicKind::StreamReset {
                            code: DnsQuicKind::DOQ_INTERNAL_ERROR,
                        }),
                        "expected StreamReset(0x1), got {reset_err:?}"
                    );

                    let ok2 = reset_resolver
                        .resolve(
                            ResolveRequest::new("ok2.doq.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(ok2, vec!["192.0.2.54:443".parse::<SocketAddr>().unwrap()]);
                    assert_eq!(
                        reset_primary.accepted_connections(),
                        1,
                        "isolated RESET_STREAM(DOQ_INTERNAL_ERROR) must keep the pooled QUIC connection alive"
                    );

                    // Failover to backup DoQ server on DOQ_ERROR_RESERVED (0xd098ea5e)
                    // RESET_STREAM (RFC 9250 §4.3.4).
                    let combined_tls = RustlsConnector::with_extra_roots(&[
                        Certificate::from_der(reset_primary.cert_der().to_vec()),
                        Certificate::from_der(healthy_backup.cert_der().to_vec()),
                    ]);
                    let failover = DnsResolver::builder()
                        .config(
                            DnsConfig::from_name_servers([
                                NameServer::doq(reset_primary.addr(), "reset.doq.test").unwrap(),
                                NameServer::doq(healthy_backup.addr(), "backup.doq.test").unwrap(),
                            ])
                            .with_lookup_order([LookupSource::Dns])
                            .with_timeout(Duration::from_secs(3))
                            .with_attempts(1)
                            .with_cache_max_entries(0),
                        )
                        .tls(combined_tls)
                        .build()
                        .unwrap();
                    let failover_addrs = failover
                        .resolve(
                            ResolveRequest::new("reserved-reset.doq.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(
                        failover_addrs,
                        vec!["192.0.2.55:443".parse::<SocketAddr>().unwrap()]
                    );

                    // Failover to backup DoQ server on CONNECTION_CLOSE(DOQ_EXCESSIVE_LOAD = 0x4).
                    let overload_addrs = failover
                        .resolve(
                            ResolveRequest::new("overload.doq.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(
                        overload_addrs,
                        vec!["192.0.2.55:443".parse::<SocketAddr>().unwrap()]
                    );
                })
                .unwrap();
            }
        }
    };
}

#[cfg(feature = "doh3")]
macro_rules! doh3_contract_mod {
    ($runtime:ident, $client:ident) => {
        pub(super) mod doh3 {
            use std::collections::HashSet;
            use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
            use std::pin::pin;
            use std::sync::Arc;
            use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
            use std::time::{Duration, Instant};

            use aioduct::dns::{
                DnsConfig, DnsError, DnsHttpKind, DnsResolver, DnsTlsKind, LookupSource, NameServer,
            };
            use aioduct::runtime::$runtime;
            use aioduct::tls::{Certificate, RustlsConnector};
            use aioduct::{
                AddressFamily, EndpointOutcome, HttpProtocolError, Resolve, ResolveRequest,
                RuntimeCompletion, ServiceBindingQuery, $client as Client,
            };
            use aioduct_test_server::h1::{H1Server, hello};
            use futures_util::StreamExt;
            use futures_util::future::join;
            use http::StatusCode;

            use super::super::super::super::mock_server::{
                MockDnsServer, MockRecord, MockReply, ReplyGate, TYPE_A, TYPE_AAAA, TYPE_HTTPS,
                encode_alpn_param_value, encode_svc_param_wire,
            };
            use super::super::super::super::mock_tls_server::{
                Doh3AlpnMode, Doh3ServerHooks, MockDoh3Reply, MockDoh3Server,
            };
            #[cfg(feature = "doh")]
            use super::super::super::super::mock_tls_server::{
                DohAlpnMode, MockDohReply, MockDohServer,
            };
            use super::super::super::{
                assert_doh_age_ttl_oracle, assert_doh_no_redirect_oracle,
                assert_doh_oversized_stream_oracle, assert_doh3_request_oracle, endpoint_query,
            };

            fn doh3_resolver(server: &MockDoh3Server, host: &str, path: &str) -> DnsResolver {
                DnsResolver::builder()
                    .config(
                        DnsConfig::from_name_servers([NameServer::doh3(
                            server.addr(),
                            format!("https://{host}{path}"),
                        )
                        .unwrap()])
                        .with_lookup_order([LookupSource::Dns])
                        .with_timeout(Duration::from_secs(3))
                        .with_attempts(1)
                        .with_cache_max_entries(0),
                    )
                    .tls(server.trusted_connector())
                    .build()
                    .unwrap()
            }

            #[test]
            fn doh3_happy_path_a_aaaa_cname_nxdomain_age_discovery_https_and_http_engine() {
                let origin = H1Server::spawn(hello);
                let origin_port = origin.addr.port();

                let server = MockDoh3Server::spawn_with_hooks(
                    &["doh3.example.test"],
                    Doh3AlpnMode::H3,
                    Doh3ServerHooks {
                        send_grease_uni_stream: true,
                        ..Doh3ServerHooks::default()
                    },
                    |req| match (req.query.qname_lower.as_str(), req.query.qtype) {
                        ("dual.doh3.test.", TYPE_A) => {
                            MockDoh3Reply::ok(MockReply::noerror(vec![MockRecord::A {
                                name: "dual.doh3.test.".to_owned(),
                                ttl: 60,
                                ip: Ipv4Addr::new(192, 0, 2, 140),
                            }]))
                            .with_split_chunks()
                            .with_1xx_interim()
                            .with_set_cookie("sid=never-stored; Path=/")
                        }
                        ("dual.doh3.test.", TYPE_AAAA) => {
                            MockDoh3Reply::ok(MockReply::noerror(vec![MockRecord::Aaaa {
                                name: "dual.doh3.test.".to_owned(),
                                ttl: 60,
                                ip: "2001:db8::140".parse::<Ipv6Addr>().unwrap(),
                            }]))
                        }
                        ("alias.doh3.test.", TYPE_A) => MockDoh3Reply::ok(MockReply::noerror(vec![
                            MockRecord::Cname {
                                name: "alias.doh3.test.".to_owned(),
                                ttl: 60,
                                target: "target.doh3.test.".to_owned(),
                            },
                            MockRecord::A {
                                name: "target.doh3.test.".to_owned(),
                                ttl: 60,
                                ip: Ipv4Addr::new(198, 51, 100, 140),
                            },
                        ])),
                        ("aged.doh3.test.", TYPE_A) => {
                            MockDoh3Reply::ok(MockReply::noerror(vec![MockRecord::A {
                                name: "aged.doh3.test.".to_owned(),
                                ttl: 60,
                                ip: Ipv4Addr::new(203, 0, 113, 140),
                            }]))
                            .with_age("25")
                        }
                        ("aged.doh3.test.", TYPE_AAAA) => {
                            MockDoh3Reply::ok(MockReply::nodata_with_soa("doh3.test.", 60))
                        }
                        ("svc.doh3.test.", TYPE_HTTPS) => {
                            let mut params = Vec::new();
                            encode_svc_param_wire(
                                1,
                                &encode_alpn_param_value(&[b"h3", b"h2"]),
                                &mut params,
                            );
                            let mut reply = MockReply::noerror(vec![MockRecord::https_alias(
                                "svc.doh3.test.",
                                60,
                                "edge.doh3.test.",
                            )]);
                            reply.additionals = vec![
                                MockRecord::https_service("edge.doh3.test.", 60, 1, ".", params),
                                MockRecord::A {
                                    name: "edge.doh3.test.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::new(192, 0, 2, 145),
                                },
                            ];
                            MockDoh3Reply::ok(reply)
                        }
                        ("service.doh3.test.", TYPE_A) => {
                            MockDoh3Reply::ok(MockReply::noerror(vec![MockRecord::A {
                                name: "service.doh3.test.".to_owned(),
                                ttl: 60,
                                ip: Ipv4Addr::LOCALHOST,
                            }]))
                        }
                        ("service.doh3.test.", TYPE_AAAA) => {
                            MockDoh3Reply::ok(MockReply::nodata_with_soa("doh3.test.", 60))
                        }
                        _ => MockDoh3Reply::ok(MockReply::nxdomain_with_soa("doh3.test.", 30)),
                    },
                );

                let ns = NameServer::doh3(
                    server.addr(),
                    "https://doh3.example.test/dns-query?profile=strict",
                )
                .unwrap();
                assert!(ns.is_doh3());
                assert!(!ns.is_doh());
                assert!(!ns.is_doq());
                assert!(!ns.is_dot());
                assert_eq!(
                    ns.doh_endpoint_url(),
                    Some("https://doh3.example.test/dns-query?profile=strict")
                );

                let resolver = doh3_resolver(&server, "doh3.example.test", "/dns-query?profile=strict");
                let client = Client::builder()
                    .resolver(resolver.clone())
                    .timeout(Duration::from_secs(5))
                    .build()
                    .unwrap();

                $runtime::block_on(async {
                    // Dual-stack A + AAAA (A delivered in split DATA chunks + 1xx interim + Set-Cookie).
                    let addrs = resolver
                        .resolve(
                            ResolveRequest::new("dual.doh3.test.", 443)
                                .with_address_family(AddressFamily::PreferIpv4),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(
                        addrs,
                        vec![
                            "192.0.2.140:443".parse::<SocketAddr>().unwrap(),
                            "[2001:db8::140]:443".parse::<SocketAddr>().unwrap(),
                        ]
                    );

                    // CNAME chain.
                    let alias_addrs = resolver
                        .resolve(
                            ResolveRequest::new("alias.doh3.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(
                        alias_addrs,
                        vec!["198.51.100.140:443".parse::<SocketAddr>().unwrap()]
                    );

                    // RFC 8484 §5.1 Age TTL deduction (60 - 25 = ~35s).
                    let mut aged_stream = resolver
                        .resolve_endpoints(endpoint_query("aged.doh3.test."))
                        .drive::<$runtime>();
                    let mut saw_aged_ttl = None;
                    while let Some(item) = aged_stream.next().await {
                        let update = item.unwrap();
                        if matches!(update.outcome, EndpointOutcome::Addresses(_)) {
                            saw_aged_ttl = update.ttl;
                        }
                    }
                    assert_doh_age_ttl_oracle(saw_aged_ttl, 35);

                    // Streaming endpoint discovery + NXDOMAIN.
                    let mut nx_stream = resolver
                        .resolve_endpoints(endpoint_query("missing.doh3.test."))
                        .drive::<$runtime>();
                    let nx_update = nx_stream.next().await.unwrap().unwrap();
                    assert!(matches!(nx_update.outcome, EndpointOutcome::NxDomain));

                    // RFC 9460 HTTPS service binding over DoH3.
                    let sb = resolver
                        .resolve_service_binding(ServiceBindingQuery::https("svc.doh3.test.", 443))
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(sb.endpoints.len(), 1);
                    assert_eq!(
                        sb.additional_addresses_for("edge.doh3.test."),
                        &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 145))]
                    );

                    // End-to-end HttpEngine request backed by DoH3 resolver.
                    let resp = client
                        .get(&format!("http://service.doh3.test:{origin_port}/hello"))
                        .unwrap()
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(resp.status(), StatusCode::OK);
                    assert_eq!(resp.text().await.unwrap(), "hello aioduct");
                })
                .unwrap();

                assert_eq!(
                    server.accepted_connections(),
                    1,
                    "all DoH3 lookups must reuse 1 pooled QUIC + HTTP/3 connection"
                );
                assert_doh3_request_oracle(
                    &server.requests(),
                    "doh3.example.test",
                    "/dns-query?profile=strict",
                );
            }

            #[test]
            fn doh3_multiplexing_goaway_request_rejected_version_fallback_and_early_stop_sending() {
                // 1. Concurrent multiplexing + out-of-order replies + early STOP_SENDING
                //    + H3_REQUEST_REJECTED (0x010b) retry all on one pooled server.
                let aaaa_gate = ReplyGate::new();
                let aaaa_gate_bg = aaaa_gate.clone();
                let reject_once = Arc::new(AtomicBool::new(true));
                let reject_once_bg = Arc::clone(&reject_once);
                let mux_server =
                    MockDoh3Server::spawn(&["mux.doh3.test"], Doh3AlpnMode::H3, move |req| {
                        match (req.query.qname_lower.as_str(), req.query.qtype) {
                            ("dual.mux.test.", TYPE_AAAA) => MockDoh3Reply::ok(
                                MockReply::noerror(vec![MockRecord::Aaaa {
                                    name: "dual.mux.test.".to_owned(),
                                    ttl: 60,
                                    ip: "2001:db8::195".parse::<Ipv6Addr>().unwrap(),
                                }])
                                .with_gate(aaaa_gate_bg.clone()),
                            ),
                            ("dual.mux.test.", TYPE_A) => {
                                MockDoh3Reply::ok(MockReply::noerror(vec![MockRecord::A {
                                    name: "dual.mux.test.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::new(192, 0, 2, 195),
                                }]))
                            }
                            ("early.mux.test.", TYPE_A) => {
                                MockDoh3Reply::ok(MockReply::noerror(vec![MockRecord::A {
                                    name: "early.mux.test.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::new(192, 0, 2, 196),
                                }]))
                                .with_stop_sending_early()
                            }
                            ("rejected.mux.test.", TYPE_A)
                                if reject_once_bg.swap(false, Ordering::SeqCst) =>
                            {
                                MockDoh3Reply::ResetStream(HttpProtocolError::H3_REQUEST_REJECTED)
                            }
                            ("rejected.mux.test.", TYPE_A) => {
                                MockDoh3Reply::ok(MockReply::noerror(vec![MockRecord::A {
                                    name: "rejected.mux.test.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::new(192, 0, 2, 197),
                                }]))
                            }
                            ("fallback.mux.test.", TYPE_A) => {
                                MockDoh3Reply::ResetStream(HttpProtocolError::H3_VERSION_FALLBACK)
                            }
                            ("overload.mux.test.", TYPE_A) => {
                                MockDoh3Reply::CloseConnection(HttpProtocolError::H3_EXCESSIVE_LOAD)
                            }
                            _ => MockDoh3Reply::ok(MockReply::nxdomain_with_soa("mux.test.", 30)),
                        }
                    });

                // 2. GOAWAY while an active stream is in flight: active stream finishes
                //    cleanly on Conn #1 while concurrent post-GOAWAY query dials Conn #2.
                let goaway_gate = ReplyGate::new();
                let inflight_gate = ReplyGate::new();
                let inflight_gate_bg = inflight_gate.clone();
                let goaway_server = MockDoh3Server::spawn_with_hooks(
                    &["goaway.doh3.test"],
                    Doh3AlpnMode::H3,
                    Doh3ServerHooks {
                        first_conn_goaway_gate: Some(goaway_gate.clone()),
                        ..Doh3ServerHooks::default()
                    },
                    move |req| match (req.query.qname_lower.as_str(), req.query.qtype) {
                        ("inflight.goaway.test.", TYPE_A) => MockDoh3Reply::ok(
                            MockReply::noerror(vec![MockRecord::A {
                                name: "inflight.goaway.test.".to_owned(),
                                ttl: 60,
                                ip: Ipv4Addr::new(198, 51, 100, 191),
                            }])
                            .with_gate(inflight_gate_bg.clone()),
                        ),
                        ("after.goaway.test.", TYPE_A) => {
                            MockDoh3Reply::ok(MockReply::noerror(vec![MockRecord::A {
                                name: "after.goaway.test.".to_owned(),
                                ttl: 60,
                                ip: Ipv4Addr::new(198, 51, 100, 192),
                            }]))
                        }
                        _ => MockDoh3Reply::ok(MockReply::nxdomain_with_soa("goaway.test.", 30)),
                    },
                );

                // 3. Backup server for explicit ordered failover on H3_VERSION_FALLBACK
                //    and CONNECTION_CLOSE(H3_EXCESSIVE_LOAD), plus DoH (H2) backup spawned
                //    outside `$runtime::block_on` so its thread join never blocks the executor.
                let backup = MockDoh3Server::spawn(&["backup.doh3.test"], Doh3AlpnMode::H3, |req| {
                    MockDoh3Reply::ok(MockReply::noerror(vec![MockRecord::A {
                        name: req.query.qname_lower.clone(),
                        ttl: 30,
                        ip: Ipv4Addr::new(192, 0, 2, 199),
                    }]))
                });
                #[cfg(feature = "doh")]
                let doh_backup =
                    MockDohServer::spawn(&["backup.doh.test"], DohAlpnMode::Http2Only, |req| {
                        MockDohReply::ok(MockReply::noerror(vec![MockRecord::A {
                            name: req.query.qname_lower.clone(),
                            ttl: 30,
                            ip: Ipv4Addr::new(198, 51, 100, 200),
                        }]))
                    });

                let mux_resolver = doh3_resolver(&mux_server, "mux.doh3.test", "/dns-query");
                let goaway_resolver = doh3_resolver(&goaway_server, "goaway.doh3.test", "/dns-query");

                $runtime::block_on(async {
                    // 1a. Concurrent dual-stack over 1 DoH3 connection with out-of-order replies.
                    let mut stream = mux_resolver
                        .resolve_endpoints(endpoint_query("dual.mux.test."))
                        .drive::<$runtime>();
                    let first = stream.next().await.unwrap().unwrap();
                    assert!(matches!(
                        first.outcome,
                        EndpointOutcome::Addresses(ref addrs)
                            if addrs == &["192.0.2.195:8443".parse::<SocketAddr>().unwrap()]
                    ));
                    let wait_deadline = Instant::now() + Duration::from_secs(3);
                    while mux_server.requests().len() < 2 && Instant::now() < wait_deadline {
                        $runtime::sleep(Duration::from_millis(5)).await;
                    }
                    assert!(mux_server.requests().len() >= 2);
                    assert!(mux_server.max_concurrent_streams() >= 2);
                    aaaa_gate.open();
                    let second = stream.next().await.unwrap().unwrap();
                    assert!(matches!(
                        second.outcome,
                        EndpointOutcome::Addresses(ref addrs)
                            if addrs == &["[2001:db8::195]:8443".parse::<SocketAddr>().unwrap()]
                    ));
                    assert!(stream.next().await.is_none());

                    // 1b. RFC 9114 §4.1 early response + STOP_SENDING(H3_NO_ERROR) succeeds
                    //     without tearing down the pooled connection.
                    let early = mux_resolver
                        .resolve(
                            ResolveRequest::new("early.mux.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(early, vec!["192.0.2.196:443".parse::<SocketAddr>().unwrap()]);

                    // 1c. H3_REQUEST_REJECTED (0x010b) transparently retries once and succeeds.
                    let retried = mux_resolver
                        .resolve(
                            ResolveRequest::new("rejected.mux.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(
                        retried,
                        vec!["192.0.2.197:443".parse::<SocketAddr>().unwrap()]
                    );
                    assert_eq!(mux_server.accepted_connections(), 1);

                    // Check distinct client-initiated bidi stream IDs (0, 4, 8, ...).
                    let stream_ids: HashSet<u64> =
                        mux_server.requests().iter().map(|r| r.stream_id).collect();
                    assert!(stream_ids.len() >= 4);
                    assert!(stream_ids.iter().all(|&id| id % 4 == 0));

                    // 1d. Single-server H3_VERSION_FALLBACK stays fail-closed (no silent downgrade).
                    let fb_err = mux_resolver
                        .resolve(
                            ResolveRequest::new("fallback.mux.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap_err();
                    assert_eq!(
                        fb_err.dns().and_then(DnsError::http_kind),
                        Some(DnsHttpKind::StreamReset {
                            reason: Some(HttpProtocolError::H3_VERSION_FALLBACK),
                        }),
                        "expected fail-closed StreamReset(H3_VERSION_FALLBACK), got {fb_err:?}"
                    );

                    // 2. GOAWAY draining + concurrent Conn #2 rebuild.
                    let inflight_fut = pin!(
                        goaway_resolver
                            .resolve(
                                ResolveRequest::new("inflight.goaway.test.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                    );
                    let trigger_fut = pin!(async {
                        let deadline = Instant::now() + Duration::from_secs(3);
                        while goaway_server.requests().is_empty() && Instant::now() < deadline {
                            $runtime::sleep(Duration::from_millis(5)).await;
                        }
                        assert!(!goaway_server.requests().is_empty());
                        goaway_gate.open();
                        $runtime::sleep(Duration::from_millis(30)).await;
                        let concurrent_after = goaway_resolver
                            .resolve(
                                ResolveRequest::new("after.goaway.test.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(
                            concurrent_after,
                            vec!["198.51.100.192:443".parse::<SocketAddr>().unwrap()]
                        );
                        inflight_gate.open();
                    });
                    let (inflight_res, ()) = join(inflight_fut, trigger_fut).await;
                    assert_eq!(
                        inflight_res.unwrap(),
                        vec!["198.51.100.191:443".parse::<SocketAddr>().unwrap()]
                    );
                    let close_deadline = Instant::now() + Duration::from_secs(3);
                    while goaway_server.closed_connections() < 1 && Instant::now() < close_deadline
                    {
                        $runtime::sleep(Duration::from_millis(5)).await;
                    }
                    assert!(goaway_server.closed_connections() >= 1);
                    assert_eq!(goaway_server.accepted_connections(), 2);

                    // 3. Explicit ordered failover on H3_VERSION_FALLBACK and H3_EXCESSIVE_LOAD.
                    let combined_tls = RustlsConnector::with_extra_roots(&[
                        Certificate::from_der(mux_server.cert_der().to_vec()),
                        Certificate::from_der(backup.cert_der().to_vec()),
                    ]);
                    let failover = DnsResolver::builder()
                        .config(
                            DnsConfig::from_name_servers([
                                NameServer::doh3(
                                    mux_server.addr(),
                                    "https://mux.doh3.test/dns-query",
                                )
                                .unwrap(),
                                NameServer::doh3(
                                    backup.addr(),
                                    "https://backup.doh3.test/dns-query",
                                )
                                .unwrap(),
                            ])
                            .with_lookup_order([LookupSource::Dns])
                            .with_timeout(Duration::from_secs(3))
                            .with_attempts(1)
                            .with_cache_max_entries(0),
                        )
                        .tls(combined_tls)
                        .build()
                        .unwrap();

                    for name in ["fallback.mux.test.", "overload.mux.test."] {
                        let addrs = failover
                            .resolve(
                                ResolveRequest::new(name, 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(addrs, vec!["192.0.2.199:443".parse::<SocketAddr>().unwrap()]);
                    }

                    // 4. Explicit ordered cross-protocol fallback [DoH3, DoH (H2)] when
                    //    the DoH3 upstream replies with H3_VERSION_FALLBACK.
                    #[cfg(feature = "doh")]
                    {
                        let cross_tls = RustlsConnector::with_extra_roots(&[
                            Certificate::from_der(mux_server.cert_der().to_vec()),
                            Certificate::from_der(doh_backup.cert_der().to_vec()),
                        ]);
                        let cross_failover = DnsResolver::builder()
                            .config(
                                DnsConfig::from_name_servers([
                                    NameServer::doh3(
                                        mux_server.addr(),
                                        "https://mux.doh3.test/dns-query",
                                    )
                                    .unwrap(),
                                    NameServer::doh(
                                        doh_backup.addr(),
                                        "https://backup.doh.test/dns-query",
                                    )
                                    .unwrap(),
                                ])
                                .with_lookup_order([LookupSource::Dns])
                                .with_timeout(Duration::from_secs(3))
                                .with_attempts(1)
                                .with_cache_max_entries(0),
                            )
                            .tls(cross_tls)
                            .build()
                            .unwrap();
                        let fallback_addrs = cross_failover
                            .resolve(
                                ResolveRequest::new("fallback.mux.test.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap();
                        assert_eq!(
                            fallback_addrs,
                            vec!["198.51.100.200:443".parse::<SocketAddr>().unwrap()]
                        );
                        assert_eq!(doh_backup.requests().len(), 1);
                    }
                })
                .unwrap();
            }

            #[test]
            fn doh3_stream_cancellation_keeps_connection_alive_and_emits_request_cancelled() {
                let server =
                    MockDoh3Server::spawn(&["cancel.doh3.test"], Doh3AlpnMode::H3, |req| {
                        match (req.query.qname_lower.as_str(), req.query.qtype) {
                            ("fast.cancel.test.", TYPE_A) => {
                                MockDoh3Reply::ok(MockReply::noerror(vec![MockRecord::A {
                                    name: "fast.cancel.test.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::new(192, 0, 2, 180),
                                }]))
                            }
                            ("dangling.cancel.test.", TYPE_A) => {
                                MockDoh3Reply::ok(MockReply::noerror(vec![MockRecord::A {
                                    name: "dangling.cancel.test.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::new(192, 0, 2, 181),
                                }]))
                                .with_dangling_no_fin()
                            }
                            ("hang.cancel.test.", _) => MockDoh3Reply::HangBeforeHeaders,
                            _ => MockDoh3Reply::ok(MockReply::nxdomain_with_soa("cancel.test.", 30)),
                        }
                    });

                let resolver = DnsResolver::builder()
                    .config(
                        DnsConfig::from_name_servers([NameServer::doh3(
                            server.addr(),
                            "https://cancel.doh3.test/dns-query",
                        )
                        .unwrap()])
                        .with_lookup_order([LookupSource::Dns])
                        .with_timeout(Duration::from_millis(250))
                        .with_attempts(1)
                        .with_cache_max_entries(0),
                    )
                    .tls(server.trusted_connector())
                    .build()
                    .unwrap();

                $runtime::block_on(async {
                    let warm = resolver
                        .resolve(
                            ResolveRequest::new("fast.cancel.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(warm, vec!["192.0.2.180:443".parse::<SocketAddr>().unwrap()]);

                    for stalled in ["hang.cancel.test.", "dangling.cancel.test."] {
                        let err = resolver
                            .resolve(
                                ResolveRequest::new(stalled, 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap_err();
                        assert!(
                            err.is_timeout(),
                            "stalled DoH3 query {stalled} must time out cleanly, got {err:?}"
                        );
                    }

                    let after = resolver
                        .resolve(
                            ResolveRequest::new("fast.cancel.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap();
                    assert_eq!(after, vec!["192.0.2.180:443".parse::<SocketAddr>().unwrap()]);
                })
                .unwrap();

                assert_eq!(
                    server.accepted_connections(),
                    1,
                    "cancelling stalled DoH3 streams must keep the pooled QUIC connection alive"
                );
                assert!(
                    server.wait_for_stop_sending_code(
                        HttpProtocolError::H3_REQUEST_CANCELLED,
                        Duration::from_secs(3),
                    ),
                    "cancelling DoH3 streams must emit STOP_SENDING(H3_REQUEST_CANCELLED)"
                );
            }

            #[test]
            fn doh3_security_alpn_tls_http_validation_oversized_and_protocol_violations() {
                // 0. HttpEngineBuilder::dns_over_http3 input validation.
                assert!(
                    Client::builder()
                        .dns_over_http3(IpAddr::V4(Ipv4Addr::UNSPECIFIED), "cloudflare-dns.com")
                        .is_err()
                );
                assert!(
                    Client::builder()
                        .dns_over_http3(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), "")
                        .is_err()
                );
                assert!(
                    Client::builder()
                        .dns_over_http3(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), "bad/host")
                        .is_err()
                );
                let _valid_v4 = Client::builder()
                    .dns_over_http3(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), "cloudflare-dns.com")
                    .unwrap()
                    .build()
                    .unwrap();
                let _valid_v6 = Client::builder()
                    .dns_over_http3(
                        "2606:4700:4700::1111".parse().unwrap(),
                        "cloudflare-dns.com",
                    )
                    .unwrap()
                    .build()
                    .unwrap();

                // 1. Strict ALPN enforcement ("h3" only) -> AlpnMismatch.
                let alpn_none =
                    MockDoh3Server::spawn(&["alpn-none.doh3.test"], Doh3AlpnMode::None, |_| {
                        MockDoh3Reply::ok(MockReply::nxdomain_with_soa("doh3.test.", 30))
                    });
                let alpn_h2 =
                    MockDoh3Server::spawn(&["alpn-h2.doh3.test"], Doh3AlpnMode::WrongH2, |_| {
                        MockDoh3Reply::ok(MockReply::nxdomain_with_soa("doh3.test.", 30))
                    });
                let alpn_doq =
                    MockDoh3Server::spawn(&["alpn-doq.doh3.test"], Doh3AlpnMode::WrongDoq, |_| {
                        MockDoh3Reply::ok(MockReply::nxdomain_with_soa("doh3.test.", 30))
                    });

                // 2. TLS cert verification failure (untrusted CA + SAN mismatch) + UDP trap
                //    proving zero fallback to cleartext DNS.
                let untrusted =
                    MockDoh3Server::spawn(&["untrusted.doh3.test"], Doh3AlpnMode::H3, |_| {
                        MockDoh3Reply::ok(MockReply::nxdomain_with_soa("doh3.test.", 30))
                    });
                let wrong_san =
                    MockDoh3Server::spawn(&["other.doh3.test"], Doh3AlpnMode::H3, |_| {
                        MockDoh3Reply::ok(MockReply::nxdomain_with_soa("doh3.test.", 30))
                    });
                let udp_trap_hits = Arc::new(AtomicUsize::new(0));
                let udp_trap_hits_bg = Arc::clone(&udp_trap_hits);
                let _udp_trap = MockDnsServer::spawn(move |_| {
                    udp_trap_hits_bg.fetch_add(1, Ordering::SeqCst);
                    MockReply::nxdomain_with_soa("trap.test.", 30)
                });

                // 3. HTTP-layer RFC 8484 validation failures (404, 302 redirect never followed,
                //    wrong Content-Type, Content-Encoding: gzip, empty body, >65535-byte stream).
                let redirect_trap_hits = Arc::new(AtomicUsize::new(0));
                let redirect_trap_hits_bg = Arc::clone(&redirect_trap_hits);
                let redirect_trap =
                    MockDoh3Server::spawn(&["trap.doh3.test"], Doh3AlpnMode::H3, move |_| {
                        redirect_trap_hits_bg.fetch_add(1, Ordering::SeqCst);
                        MockDoh3Reply::ok(MockReply::nxdomain_with_soa("trap.test.", 30))
                    });
                let trap_loc = format!("https://trap.doh3.test:{}/dns-query", redirect_trap.addr().port());
                let http_bad = MockDoh3Server::spawn(
                    &["bad-http.doh3.test"],
                    Doh3AlpnMode::H3,
                    move |req| match req.query.qname_lower.as_str() {
                        "notfound.bad.test." => {
                            MockDoh3Reply::ok(MockReply::nxdomain_with_soa("bad.test.", 30))
                                .with_status(StatusCode::NOT_FOUND)
                        }
                        "redirect.bad.test." => {
                            MockDoh3Reply::ok(MockReply::nxdomain_with_soa("bad.test.", 30))
                                .with_status(StatusCode::FOUND)
                                .with_location(&trap_loc)
                        }
                        "bad-ct.bad.test." => {
                            MockDoh3Reply::ok(MockReply::nxdomain_with_soa("bad.test.", 30))
                                .with_content_type(Some("application/json"))
                        }
                        "bad-ce.bad.test." => {
                            MockDoh3Reply::ok(MockReply::nxdomain_with_soa("bad.test.", 30))
                                .with_content_encoding("gzip")
                        }
                        "empty.bad.test." => {
                            MockDoh3Reply::ok(MockReply::nxdomain_with_soa("bad.test.", 30))
                                .with_empty_body()
                        }
                        "oversized.bad.test." => MockDoh3Reply::OversizedStreamed {
                            chunk_size: 8192,
                            chunk_count: 16,
                        },
                        _ => MockDoh3Reply::ok(MockReply::nxdomain_with_soa("bad.test.", 30)),
                    },
                );

                // 4. Connection-level HTTP/3 protocol violations: Push stream -> H3_ID_ERROR,
                //    closed server control stream -> H3_CLOSED_CRITICAL_STREAM.
                let push_bad = MockDoh3Server::spawn_with_hooks(
                    &["push.doh3.test"],
                    Doh3AlpnMode::H3,
                    Doh3ServerHooks {
                        send_push_stream_on_accept: true,
                        ..Doh3ServerHooks::default()
                    },
                    |_| MockDoh3Reply::HangBeforeHeaders,
                );
                let ctrl_closed = MockDoh3Server::spawn_with_hooks(
                    &["ctrl.doh3.test"],
                    Doh3AlpnMode::H3,
                    Doh3ServerHooks {
                        close_control_stream_on_accept: true,
                        ..Doh3ServerHooks::default()
                    },
                    |_| MockDoh3Reply::HangBeforeHeaders,
                );

                async fn wait_for_close_code_async(
                    server: &MockDoh3Server,
                    expected_code: u64,
                    timeout: Duration,
                ) -> bool {
                    let deadline = Instant::now() + timeout;
                    while !server.has_close_code(expected_code) && Instant::now() < deadline {
                        $runtime::sleep(Duration::from_millis(5)).await;
                    }
                    server.has_close_code(expected_code)
                }

                $runtime::block_on(async {
                    for (label, host, server) in [
                        ("missing ALPN", "alpn-none.doh3.test", &alpn_none),
                        ("wrong ALPN h2", "alpn-h2.doh3.test", &alpn_h2),
                        ("wrong ALPN doq", "alpn-doq.doh3.test", &alpn_doq),
                    ] {
                        let r = doh3_resolver(server, host, "/dns-query");
                        let err = r
                            .resolve(
                                ResolveRequest::new("check.test.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<$runtime>()
                            .await
                            .unwrap_err();
                        assert_eq!(
                            err.dns().and_then(DnsError::tls_kind),
                            Some(DnsTlsKind::AlpnMismatch),
                            "expected AlpnMismatch for {label}, got {err:?}"
                        );
                        assert!(server.requests().is_empty());
                    }

                    // Untrusted root cert -> Certificate.
                    let untrusted_resolver = DnsResolver::builder()
                        .config(
                            DnsConfig::from_name_servers([NameServer::doh3(
                                untrusted.addr(),
                                "https://untrusted.doh3.test/dns-query",
                            )
                            .unwrap()])
                            .with_lookup_order([LookupSource::Dns])
                            .with_timeout(Duration::from_secs(3))
                            .with_attempts(1)
                            .with_cache_max_entries(0),
                        )
                        .tls(RustlsConnector::with_extra_roots(&[]))
                        .build()
                        .unwrap();
                    let cert_err = untrusted_resolver
                        .resolve(
                            ResolveRequest::new("check.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap_err();
                    assert_eq!(
                        cert_err.dns().and_then(DnsError::tls_kind),
                        Some(DnsTlsKind::Certificate),
                        "expected Certificate for untrusted CA, got {cert_err:?}"
                    );
                    assert!(untrusted.requests().is_empty());

                    // SAN mismatch -> Certificate.
                    let san_resolver = doh3_resolver(&wrong_san, "expected.doh3.test", "/dns-query");
                    let san_err = san_resolver
                        .resolve(
                            ResolveRequest::new("check.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap_err();
                    assert_eq!(
                        san_err.dns().and_then(DnsError::tls_kind),
                        Some(DnsTlsKind::Certificate),
                        "expected Certificate for SAN mismatch, got {san_err:?}"
                    );
                    assert!(wrong_san.requests().is_empty());
                    assert_eq!(udp_trap_hits.load(Ordering::SeqCst), 0);

                    // HTTP-layer RFC 8484 rejections.
                    let http_resolver =
                        doh3_resolver(&http_bad, "bad-http.doh3.test", "/dns-query");
                    let err_404 = http_resolver
                        .resolve(
                            ResolveRequest::new("notfound.bad.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap_err();
                    assert_eq!(
                        err_404.dns().and_then(DnsError::http_kind),
                        Some(DnsHttpKind::UnexpectedStatus { status: 404 })
                    );

                    let err_302 = http_resolver
                        .resolve(
                            ResolveRequest::new("redirect.bad.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap_err();
                    assert_eq!(
                        err_302.dns().and_then(DnsError::http_kind),
                        Some(DnsHttpKind::UnexpectedStatus { status: 302 })
                    );
                    assert_doh_no_redirect_oracle(redirect_trap_hits.load(Ordering::SeqCst));

                    let err_ct = http_resolver
                        .resolve(
                            ResolveRequest::new("bad-ct.bad.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap_err();
                    assert_eq!(
                        err_ct.dns().and_then(DnsError::http_kind),
                        Some(DnsHttpKind::InvalidContentType)
                    );

                    let err_ce = http_resolver
                        .resolve(
                            ResolveRequest::new("bad-ce.bad.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap_err();
                    assert_eq!(
                        err_ce.dns().and_then(DnsError::http_kind),
                        Some(DnsHttpKind::UnsupportedContentEncoding)
                    );

                    let err_empty = http_resolver
                        .resolve(
                            ResolveRequest::new("empty.bad.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap_err();
                    assert_eq!(
                        err_empty.dns().and_then(DnsError::http_kind),
                        Some(DnsHttpKind::EmptyResponseBody)
                    );

                    let err_over = http_resolver
                        .resolve(
                            ResolveRequest::new("oversized.bad.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap_err();
                    assert_eq!(
                        err_over.dns().and_then(DnsError::http_kind),
                        Some(DnsHttpKind::ResponseTooLarge { max: 65_535 })
                    );
                    assert_doh_oversized_stream_oracle(http_bad.streamed_chunks_sent(), 16);

                    // Connection-level protocol violations (Push stream & closed control stream).
                    let push_resolver = doh3_resolver(&push_bad, "push.doh3.test", "/dns-query");
                    let push_err = push_resolver
                        .resolve(
                            ResolveRequest::new("check.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap_err();
                    assert_eq!(
                        push_err.dns().and_then(DnsError::http_kind),
                        Some(DnsHttpKind::Protocol)
                    );
                    assert!(
                        wait_for_close_code_async(
                            &push_bad,
                            HttpProtocolError::H3_ID_ERROR,
                            Duration::from_secs(3),
                        )
                        .await,
                        "server push stream must trigger CONNECTION_CLOSE(H3_ID_ERROR)"
                    );

                    let ctrl_resolver = doh3_resolver(&ctrl_closed, "ctrl.doh3.test", "/dns-query");
                    let ctrl_err = ctrl_resolver
                        .resolve(
                            ResolveRequest::new("check.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<$runtime>()
                        .await
                        .unwrap_err();
                    assert_eq!(
                        ctrl_err.dns().and_then(DnsError::http_kind),
                        Some(DnsHttpKind::Protocol)
                    );
                    assert!(
                        wait_for_close_code_async(
                            &ctrl_closed,
                            HttpProtocolError::H3_CLOSED_CRITICAL_STREAM,
                            Duration::from_secs(3),
                        )
                        .await,
                        "closed server control stream must trigger CONNECTION_CLOSE(H3_CLOSED_CRITICAL_STREAM)"
                    );
                    // Also verify `H3_NO_ERROR` wait helper when resolver drops cleanly.
                    drop(http_resolver);
                    assert!(
                        wait_for_close_code_async(
                            &http_bad,
                            HttpProtocolError::H3_NO_ERROR,
                            Duration::from_secs(3),
                        )
                        .await,
                        "dropping pooled DoH3 resolver must close cleanly with H3_NO_ERROR"
                    );
                })
                .unwrap();
            }
        }
    };
}

macro_rules! encrypted_runtime_suite {
    ($name:ident, $runtime:ident, $client:ident) => {
        mod $name {
            #[cfg(feature = "dot")]
            dot_contract_mod!($runtime, $client);
            #[cfg(feature = "doh")]
            doh_contract_mod!($runtime, $client);
            #[cfg(feature = "doq")]
            doq_contract_mod!($runtime, $client);
            #[cfg(feature = "doh3")]
            doh3_contract_mod!($runtime, $client);
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    encrypted_runtime_suite!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    encrypted_runtime_suite!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    encrypted_runtime_suite!(compio, CompioRuntime, CompioClient);
}

#[cfg(feature = "blocking")]
mod blocking_encrypted {
    use std::net::Ipv4Addr;
    use std::time::{Duration, Instant};

    #[cfg(feature = "doq")]
    use aioduct::dns::DnsQuicKind;
    use aioduct::dns::{DnsConfig, DnsResolver, LookupSource, NameServer};
    use aioduct_test_server::h1::{H1Server, hello};
    use http::StatusCode;

    use super::super::mock_server::{MockRecord, MockReply, TYPE_A, TYPE_AAAA};
    #[cfg(feature = "doh3")]
    use super::super::mock_tls_server::{Doh3AlpnMode, MockDoh3Reply, MockDoh3Server};
    #[cfg(feature = "doh")]
    use super::super::mock_tls_server::{DohAlpnMode, MockDohReply, MockDohServer};
    #[cfg(feature = "doq")]
    use super::super::mock_tls_server::{DoqAlpnMode, DoqDelivery, MockDoqReply, MockDoqServer};
    #[cfg(feature = "dot")]
    use super::super::mock_tls_server::{DotAlpnMode, MockDotServer};

    macro_rules! blocking_encrypted_test {
        ($name:ident, $async_client:ident, $blocking_client:ident, $isolates_per_session:expr) => {
            #[test]
            fn $name() {
                let origin = H1Server::spawn(hello);
                let origin_port = origin.addr.port();

                #[cfg(feature = "dot")]
                {
                    let dot =
                        MockDotServer::spawn(&["blocking.dot.test"], DotAlpnMode::Dot, |q| match (
                            q.qname_lower.as_str(),
                            q.qtype,
                        ) {
                            ("app.blocking-dot.test.", TYPE_A) => {
                                MockReply::noerror(vec![MockRecord::A {
                                    name: "app.blocking-dot.test.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }])
                            }
                            ("app.blocking-dot.test.", TYPE_AAAA) => {
                                MockReply::nodata_with_soa("blocking-dot.test.", 60)
                            }
                            ("hang.blocking-dot.test.", _) => MockReply::drop_silently(),
                            _ => MockReply::nxdomain_with_soa("blocking-dot.test.", 60),
                        });
                    let resolver = DnsResolver::builder().config(
                        DnsConfig::from_name_servers([NameServer::dot(
                            dot.addr(),
                            "blocking.dot.test",
                        )
                        .unwrap()])
                        .with_lookup_order([LookupSource::Dns])
                        .with_timeout(Duration::from_secs(3))
                        .with_attempts(1)
                        .with_cache_max_entries(0),
                    ).tls(dot.trusted_connector()).build().unwrap();

                    // Session 1: resolves cleanly, then cancels a stalled DoT lookup via timeout.
                    let session1 = aioduct::$blocking_client::new(
                        aioduct::$async_client::builder()
                            .resolver(resolver.clone())
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap(),
                    )
                    .unwrap();

                    for i in 0..2 {
                        let resp = session1
                            .get(&format!("http://app.blocking-dot.test:{origin_port}/s1/{i}"))
                            .unwrap()
                            .send()
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().unwrap(), "hello aioduct");
                    }
                    assert_eq!(
                        dot.accepted_connections(),
                        1,
                        "same blocking session must reuse a single pooled DoT connection"
                    );

                    let dot_queries_before_hang = dot.queries().len();
                    let t0 = Instant::now();
                    let err = session1
                        .get(&format!("http://hang.blocking-dot.test:{origin_port}/hang"))
                        .unwrap()
                        .timeout(Duration::from_millis(250))
                        .send()
                        .unwrap_err();
                    assert!(
                        err.is_timeout(),
                        "expected timeout on stalled DoT blocking session, got {err:?}"
                    );
                    assert!(t0.elapsed() < Duration::from_secs(5));
                    assert!(
                        dot.queries().len() > dot_queries_before_hang,
                        "expected stalled blocking DoT query to reach server before timing out"
                    );
                    drop(session1);

                    // Session 2: reuses the same shared DnsResolver cleanly after Session 1 drop.
                    let session2 = aioduct::$blocking_client::new(
                        aioduct::$async_client::builder()
                            .resolver(resolver)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap(),
                    )
                    .unwrap();

                    for i in 0..2 {
                        let resp = session2
                            .get(&format!("http://app.blocking-dot.test:{origin_port}/s2/{i}"))
                            .unwrap()
                            .send()
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().unwrap(), "hello aioduct");
                    }
                    let dot_total_before_drop = dot.accepted_connections();
                    drop(session2);
                    assert!(
                        dot.wait_for_closed_connections(
                            dot_total_before_drop,
                            Duration::from_secs(5),
                        ),
                        "dropping final blocking client + DoT resolver must close all pooled TLS connections"
                    );

                    let dot_queries = dot.queries();
                    assert!(!dot_queries.is_empty());
                    assert_eq!(dot.cleartext_connections(), 0);
                    for entry in &dot_queries {
                        assert_eq!(entry.sni.as_deref(), Some("blocking.dot.test"));
                        assert_eq!(entry.alpn.as_deref(), Some(b"dot".as_slice()));
                    }
                }

                #[cfg(feature = "doh")]
                {
                    // Repeated blocking DoH HTTP/2 sessions + timeout cancellation prove zero
                    // leaked background tasks or TCP/TLS sockets across blocking sessions.
                    let doh = MockDohServer::spawn(
                        &["blocking.doh.test"],
                        DohAlpnMode::Http2AndHttp1,
                        |req| match (req.query.qname_lower.as_str(), req.query.qtype) {
                            ("app.blocking-doh.test.", TYPE_A) => {
                                MockDohReply::ok(MockReply::noerror(vec![MockRecord::A {
                                    name: "app.blocking-doh.test.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }]))
                            }
                            ("app.blocking-doh.test.", TYPE_AAAA) => MockDohReply::ok(
                                MockReply::nodata_with_soa("blocking-doh.test.", 60),
                            ),
                            ("hang.blocking-doh.test.", _) => {
                                MockDohReply::HangBeforeHeaders { gate: None }
                            }
                            _ => MockDohReply::ok(MockReply::nxdomain_with_soa(
                                "blocking-doh.test.",
                                60,
                            )),
                        },
                    );
                    let resolver = DnsResolver::builder().config(
                        DnsConfig::from_name_servers([NameServer::doh(
                            doh.addr(),
                            "https://blocking.doh.test/dns-query",
                        )
                        .unwrap()])
                        .with_lookup_order([LookupSource::Dns])
                        .with_timeout(Duration::from_secs(3))
                        .with_attempts(1)
                        .with_cache_max_entries(0),
                    ).tls(doh.trusted_connector()).build().unwrap();

                    // Session 1: resolves over H2, cancels a stalled H2 lookup, then drops.
                    let session1 = aioduct::$blocking_client::new(
                        aioduct::$async_client::builder()
                            .resolver(resolver.clone())
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap(),
                    )
                    .unwrap();

                    for i in 0..2 {
                        let resp = session1
                            .get(&format!("http://app.blocking-doh.test:{origin_port}/s1/{i}"))
                            .unwrap()
                            .send()
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().unwrap(), "hello aioduct");
                    }
                    assert_eq!(
                        doh.accepted_connections(),
                        1,
                        "same blocking session must reuse a single pooled DoH HTTP/2 connection"
                    );

                    let reqs_before_hang = doh.requests().len();
                    let t0 = Instant::now();
                    let err = session1
                        .get(&format!("http://hang.blocking-doh.test:{origin_port}/hang"))
                        .unwrap()
                        .timeout(Duration::from_millis(250))
                        .send()
                        .unwrap_err();
                    assert!(
                        err.is_timeout(),
                        "expected timeout error on stalled DoH blocking session, got {err:?}"
                    );
                    assert!(t0.elapsed() < Duration::from_secs(5));
                    assert!(
                        doh.requests().len() > reqs_before_hang,
                        "expected stalled blocking H2 DoH query to arrive at server before timing out"
                    );
                    assert_eq!(
                        doh.accepted_connections(),
                        1,
                        "stalled blocking H2 query must multiplex over the existing pooled connection"
                    );
                    drop(session1);
                    if $isolates_per_session {
                        assert!(
                            doh.wait_for_closed_connections(1, Duration::from_secs(5)),
                            "dropping per-session runtime must tear down its pooled H2 connection promptly ({}/1)",
                            doh.closed_connections(),
                        );
                    }

                    // Session 2: reuses the same shared DnsResolver cleanly after Session 1 drop.
                    let session2 = aioduct::$blocking_client::new(
                        aioduct::$async_client::builder()
                            .resolver(resolver.clone())
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap(),
                    )
                    .unwrap();

                    for i in 0..2 {
                        let resp = session2
                            .get(&format!("http://app.blocking-doh.test:{origin_port}/s2/{i}"))
                            .unwrap()
                            .send()
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().unwrap(), "hello aioduct");
                    }
                    let expected_after_s2 = if $isolates_per_session { 2 } else { 1 };
                    assert_eq!(
                        doh.accepted_connections(),
                        expected_after_s2,
                        "blocking DoH sessions should reuse connections within runtime scope"
                    );
                    drop(session2);

                    // Concurrent distinct blocking sessions sharing ONE DnsResolver on
                    // separate threads must isolate per-runtime pools with zero hang.
                    let resolver_a = resolver.clone();
                    let resolver_b = resolver;
                    let url_a = format!("http://app.blocking-doh.test:{origin_port}/shared-a");
                    let url_b = format!("http://app.blocking-doh.test:{origin_port}/shared-b");
                    let t_a = std::thread::spawn(move || {
                        let client = aioduct::$blocking_client::new(
                            aioduct::$async_client::builder()
                                .resolver(resolver_a)
                                .timeout(Duration::from_secs(5))
                                .build()
                                .unwrap(),
                        )
                        .unwrap();
                        for _ in 0..2 {
                            let resp = client.get(&url_a).unwrap().send().unwrap();
                            assert_eq!(resp.status(), StatusCode::OK);
                            assert_eq!(resp.text().unwrap(), "hello aioduct");
                        }
                    });
                    let t_b = std::thread::spawn(move || {
                        let client = aioduct::$blocking_client::new(
                            aioduct::$async_client::builder()
                                .resolver(resolver_b)
                                .timeout(Duration::from_secs(5))
                                .build()
                                .unwrap(),
                        )
                        .unwrap();
                        for _ in 0..2 {
                            let resp = client.get(&url_b).unwrap().send().unwrap();
                            assert_eq!(resp.status(), StatusCode::OK);
                            assert_eq!(resp.text().unwrap(), "hello aioduct");
                        }
                    });
                    t_a.join().unwrap();
                    t_b.join().unwrap();

                    let total_accepted = doh.accepted_connections();
                    assert!(
                        doh.wait_for_closed_connections(total_accepted, Duration::from_secs(5)),
                        "dropping all blocking clients + shared resolver must close all pooled H2 connections ({}/{})",
                        doh.closed_connections(),
                        total_accepted
                    );

                    let doh_reqs = doh.requests();
                    assert!(!doh_reqs.is_empty());
                    assert_eq!(doh.cleartext_connections(), 0);
                    for req in &doh_reqs {
                        assert_eq!(req.version, http::Version::HTTP_2);
                        assert_eq!(req.sni.as_deref(), Some("blocking.doh.test"));
                    }
                }

                #[cfg(feature = "doq")]
                {
                    let doq = MockDoqServer::spawn(
                        &["blocking.doq.test"],
                        DoqAlpnMode::Doq,
                        |entry| match (entry.query.qname_lower.as_str(), entry.query.qtype) {
                            ("app.blocking-doq.test.", TYPE_A) => {
                                MockDoqReply::ok(MockReply::noerror(vec![MockRecord::A {
                                    name: "app.blocking-doq.test.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }]))
                            }
                            ("app.blocking-doq.test.", TYPE_AAAA) => MockDoqReply::ok(
                                MockReply::nodata_with_soa("blocking-doq.test.", 60),
                            ),
                            ("hang.blocking-doq.test.", _) => {
                                MockDoqReply::ok(MockReply::noerror(vec![]))
                                    .with_delivery(DoqDelivery::DanglingNoFin)
                            }
                            _ => MockDoqReply::ok(MockReply::nxdomain_with_soa(
                                "blocking-doq.test.",
                                60,
                            )),
                        },
                    );
                    let resolver = DnsResolver::builder()
                        .config(
                            DnsConfig::from_name_servers([NameServer::doq(
                                doq.addr(),
                                "blocking.doq.test",
                            )
                            .unwrap()])
                            .with_lookup_order([LookupSource::Dns])
                            .with_timeout(Duration::from_secs(3))
                            .with_attempts(1)
                            .with_cache_max_entries(0),
                        )
                        .tls(doq.trusted_connector())
                        .build()
                        .unwrap();

                    // Session 1: resolves over pooled DoQ, cancels a dangling query, then drops.
                    let session1 = aioduct::$blocking_client::new(
                        aioduct::$async_client::builder()
                            .resolver(resolver.clone())
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap(),
                    )
                    .unwrap();

                    for i in 0..2 {
                        let resp = session1
                            .get(&format!("http://app.blocking-doq.test:{origin_port}/s1/{i}"))
                            .unwrap()
                            .send()
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().unwrap(), "hello aioduct");
                    }
                    assert_eq!(
                        doq.accepted_connections(),
                        1,
                        "same blocking session must reuse a single pooled DoQ connection"
                    );

                    let t0 = Instant::now();
                    let err = session1
                        .get(&format!("http://hang.blocking-doq.test:{origin_port}/hang"))
                        .unwrap()
                        .timeout(Duration::from_millis(250))
                        .send()
                        .unwrap_err();
                    assert!(
                        err.is_timeout(),
                        "expected timeout on stalled DoQ blocking session, got {err:?}"
                    );
                    assert!(t0.elapsed() < Duration::from_secs(5));
                    // Drive a follow-up request on the same blocking session (pumping
                    // current-thread blocking executors such as BlockingTokioClient) and
                    // verify the pooled DoQ connection stays healthy after stream cancellation.
                    let after_cancel = session1
                        .get(&format!(
                            "http://app.blocking-doq.test:{origin_port}/s1/after-cancel"
                        ))
                        .unwrap()
                        .send()
                        .unwrap();
                    assert_eq!(after_cancel.status(), StatusCode::OK);
                    assert_eq!(after_cancel.text().unwrap(), "hello aioduct");
                    assert_eq!(
                        doq.accepted_connections(),
                        1,
                        "blocking DoQ stream cancellation must keep the pooled QUIC connection alive"
                    );
                    assert!(
                        doq.wait_for_stop_sending_code(
                            DnsQuicKind::DOQ_REQUEST_CANCELLED,
                            Duration::from_secs(3),
                        ),
                        "expected STOP_SENDING(DOQ_REQUEST_CANCELLED) on blocking DoQ timeout"
                    );
                    drop(session1);
                    if $isolates_per_session {
                        assert!(
                            doq.wait_for_closed_connections(1, Duration::from_secs(5)),
                            "dropping per-session runtime must tear down its pooled DoQ connection ({}/1)",
                            doq.closed_connections()
                        );
                    }

                    // Session 2 + concurrent threads sharing one DnsResolver.
                    let resolver_a = resolver.clone();
                    let resolver_b = resolver;
                    let url_a = format!("http://app.blocking-doq.test:{origin_port}/shared-a");
                    let url_b = format!("http://app.blocking-doq.test:{origin_port}/shared-b");
                    let t_a = std::thread::spawn(move || {
                        let client = aioduct::$blocking_client::new(
                            aioduct::$async_client::builder()
                                .resolver(resolver_a)
                                .timeout(Duration::from_secs(5))
                                .build()
                                .unwrap(),
                        )
                        .unwrap();
                        for _ in 0..2 {
                            let resp = client.get(&url_a).unwrap().send().unwrap();
                            assert_eq!(resp.status(), StatusCode::OK);
                            assert_eq!(resp.text().unwrap(), "hello aioduct");
                        }
                    });
                    let t_b = std::thread::spawn(move || {
                        let client = aioduct::$blocking_client::new(
                            aioduct::$async_client::builder()
                                .resolver(resolver_b)
                                .timeout(Duration::from_secs(5))
                                .build()
                                .unwrap(),
                        )
                        .unwrap();
                        for _ in 0..2 {
                            let resp = client.get(&url_b).unwrap().send().unwrap();
                            assert_eq!(resp.status(), StatusCode::OK);
                            assert_eq!(resp.text().unwrap(), "hello aioduct");
                        }
                    });
                    t_a.join().unwrap();
                    t_b.join().unwrap();

                    let total_accepted = doq.accepted_connections();
                    assert!(
                        doq.wait_for_closed_connections(total_accepted, Duration::from_secs(5)),
                        "dropping all blocking clients + shared DoQ resolver must close all pooled QUIC connections ({}/{})",
                        doq.closed_connections(),
                        total_accepted
                    );
                    let doq_queries = doq.queries();
                    assert!(!doq_queries.is_empty());
                    for entry in &doq_queries {
                        assert_eq!(entry.sni.as_deref(), Some("blocking.doq.test"));
                        assert_eq!(entry.alpn.as_deref(), Some(b"doq".as_slice()));
                        assert_eq!(entry.query.txid, 0);
                    }
                }

                #[cfg(feature = "doh3")]
                {
                    let doh3 = MockDoh3Server::spawn(
                        &["blocking.doh3.test"],
                        Doh3AlpnMode::H3,
                        |req| match (req.query.qname_lower.as_str(), req.query.qtype) {
                            ("app.blocking-doh3.test.", TYPE_A) => {
                                MockDoh3Reply::ok(MockReply::noerror(vec![MockRecord::A {
                                    name: "app.blocking-doh3.test.".to_owned(),
                                    ttl: 60,
                                    ip: Ipv4Addr::LOCALHOST,
                                }]))
                            }
                            ("app.blocking-doh3.test.", TYPE_AAAA) => MockDoh3Reply::ok(
                                MockReply::nodata_with_soa("blocking-doh3.test.", 60),
                            ),
                            ("hang.blocking-doh3.test.", _) => MockDoh3Reply::HangBeforeHeaders,
                            _ => MockDoh3Reply::ok(MockReply::nxdomain_with_soa(
                                "blocking-doh3.test.",
                                60,
                            )),
                        },
                    );
                    let resolver = DnsResolver::builder()
                        .config(
                            DnsConfig::from_name_servers([NameServer::doh3(
                                doh3.addr(),
                                "https://blocking.doh3.test/dns-query",
                            )
                            .unwrap()])
                            .with_lookup_order([LookupSource::Dns])
                            .with_timeout(Duration::from_secs(3))
                            .with_attempts(1)
                            .with_cache_max_entries(0),
                        )
                        .tls(doh3.trusted_connector())
                        .build()
                        .unwrap();

                    let session1 = aioduct::$blocking_client::new(
                        aioduct::$async_client::builder()
                            .resolver(resolver.clone())
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap(),
                    )
                    .unwrap();

                    for i in 0..2 {
                        let resp = session1
                            .get(&format!("http://app.blocking-doh3.test:{origin_port}/s1/{i}"))
                            .unwrap()
                            .send()
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().unwrap(), "hello aioduct");
                    }
                    assert_eq!(
                        doh3.accepted_connections(),
                        1,
                        "same blocking session must reuse a single pooled DoH3 connection"
                    );

                    let t0 = Instant::now();
                    let err = session1
                        .get(&format!("http://hang.blocking-doh3.test:{origin_port}/hang"))
                        .unwrap()
                        .timeout(Duration::from_millis(250))
                        .send()
                        .unwrap_err();
                    assert!(
                        err.is_timeout(),
                        "expected timeout on stalled DoH3 blocking session, got {err:?}"
                    );
                    assert!(t0.elapsed() < Duration::from_secs(5));
                    let after_cancel = session1
                        .get(&format!(
                            "http://app.blocking-doh3.test:{origin_port}/s1/after-cancel"
                        ))
                        .unwrap()
                        .send()
                        .unwrap();
                    assert_eq!(after_cancel.status(), StatusCode::OK);
                    assert_eq!(after_cancel.text().unwrap(), "hello aioduct");
                    assert_eq!(
                        doh3.accepted_connections(),
                        1,
                        "blocking DoH3 stream cancellation must keep the pooled QUIC connection alive"
                    );
                    assert!(
                        doh3.wait_for_stop_sending_code(
                            aioduct::HttpProtocolError::H3_REQUEST_CANCELLED,
                            Duration::from_secs(3),
                        ),
                        "expected STOP_SENDING(H3_REQUEST_CANCELLED) on blocking DoH3 timeout"
                    );
                    drop(session1);
                    if $isolates_per_session {
                        assert!(
                            doh3.wait_for_closed_connections(1, Duration::from_secs(5)),
                            "dropping per-session runtime must tear down its pooled DoH3 connection ({}/1)",
                            doh3.closed_connections()
                        );
                    }

                    // Concurrent distinct blocking sessions sharing one DoH3 DnsResolver.
                    let resolver_a = resolver.clone();
                    let resolver_b = resolver;
                    let url_a = format!("http://app.blocking-doh3.test:{origin_port}/shared-a");
                    let url_b = format!("http://app.blocking-doh3.test:{origin_port}/shared-b");
                    let t_a = std::thread::spawn(move || {
                        let client = aioduct::$blocking_client::new(
                            aioduct::$async_client::builder()
                                .resolver(resolver_a)
                                .timeout(Duration::from_secs(5))
                                .build()
                                .unwrap(),
                        )
                        .unwrap();
                        for _ in 0..2 {
                            let resp = client.get(&url_a).unwrap().send().unwrap();
                            assert_eq!(resp.status(), StatusCode::OK);
                            assert_eq!(resp.text().unwrap(), "hello aioduct");
                        }
                    });
                    let t_b = std::thread::spawn(move || {
                        let client = aioduct::$blocking_client::new(
                            aioduct::$async_client::builder()
                                .resolver(resolver_b)
                                .timeout(Duration::from_secs(5))
                                .build()
                                .unwrap(),
                        )
                        .unwrap();
                        for _ in 0..2 {
                            let resp = client.get(&url_b).unwrap().send().unwrap();
                            assert_eq!(resp.status(), StatusCode::OK);
                            assert_eq!(resp.text().unwrap(), "hello aioduct");
                        }
                    });
                    t_a.join().unwrap();
                    t_b.join().unwrap();

                    let total_accepted = doh3.accepted_connections();
                    assert!(
                        doh3.wait_for_closed_connections(total_accepted, Duration::from_secs(5)),
                        "dropping all blocking clients + shared DoH3 resolver must close all pooled QUIC connections ({}/{})",
                        doh3.closed_connections(),
                        total_accepted
                    );
                    let doh3_reqs = doh3.requests();
                    assert!(!doh3_reqs.is_empty());
                    for entry in &doh3_reqs {
                        assert_eq!(entry.sni.as_deref(), Some("blocking.doh3.test"));
                        assert_eq!(entry.alpn.as_deref(), Some(b"h3".as_slice()));
                        assert_eq!(entry.query.txid, 0);
                    }
                }
            }
        };
    }

    mod contract {
        #[cfg(feature = "tokio")]
        mod tokio {
            mod blocking {
                use super::super::super::*;
                blocking_encrypted_test!(
                    sessions_and_cancellation,
                    TokioClient,
                    BlockingTokioClient,
                    true
                );
            }
        }

        #[cfg(feature = "smol")]
        mod smol {
            mod blocking {
                use super::super::super::*;
                blocking_encrypted_test!(
                    sessions_and_cancellation,
                    SmolClient,
                    BlockingSmolClient,
                    false
                );
            }
        }

        #[cfg(feature = "compio")]
        mod compio {
            mod blocking {
                use super::super::super::*;
                blocking_encrypted_test!(
                    sessions_and_cancellation,
                    CompioClient,
                    BlockingCompioClient,
                    true
                );
            }
        }
    }
}

mod custom_runtime_encrypted {
    use std::future::Future;
    use std::marker::PhantomData;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::pin::Pin;
    use std::rc::Rc;
    use std::task::{Context, Poll};
    use std::time::{Duration, Instant};

    #[cfg(feature = "doq")]
    use aioduct::dns::DnsQuicKind;
    use aioduct::dns::{DnsConfig, DnsResolver, LookupSource, NameServer};
    use aioduct::{
        AddressFamily, AioductError, LocalMode, Resolve, ResolveRequest, RuntimeCompletion,
        SendMode, ServiceBindingQuery,
    };

    use super::super::mock_server::{MockRecord, MockReply, TYPE_A, TYPE_HTTPS};
    #[cfg(feature = "doh3")]
    use super::super::mock_tls_server::{Doh3AlpnMode, MockDoh3Reply, MockDoh3Server};
    #[cfg(feature = "doh")]
    use super::super::mock_tls_server::{DohAlpnMode, MockDohReply, MockDohServer};
    #[cfg(feature = "doq")]
    use super::super::mock_tls_server::{DoqAlpnMode, MockDoqReply, MockDoqServer};
    #[cfg(feature = "dot")]
    use super::super::mock_tls_server::{DotAlpnMode, MockDotServer};
    #[cfg(feature = "doh3")]
    use super::assert_doh3_request_oracle;
    #[cfg(feature = "doq")]
    use super::assert_doq_happy_oracle;

    struct BoxSleep(Pin<Box<dyn Future<Output = ()> + Send>>);

    impl Future for BoxSleep {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            self.0.as_mut().poll(cx)
        }
    }

    fn custom_mono_now() -> aioduct::MonoTime {
        static ORIGIN: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        let origin = *ORIGIN.get_or_init(Instant::now);
        aioduct::MonoTime::ZERO.saturating_add(Instant::now().saturating_duration_since(origin))
    }

    struct CustomSendRuntime;

    impl RuntimeCompletion for CustomSendRuntime {
        type Mode = SendMode;
        type Sleep = BoxSleep;

        fn now() -> aioduct::MonoTime {
            custom_mono_now()
        }

        fn system_time() -> std::time::SystemTime {
            std::time::SystemTime::now()
        }

        fn sleep(duration: Duration) -> Self::Sleep {
            BoxSleep(Box::pin(async move {
                let _ = smol::Timer::after(duration).await;
            }))
        }

        fn sleep_until(deadline: aioduct::MonoTime) -> Self::Sleep {
            Self::sleep(deadline.saturating_duration_since(Self::now()))
        }

        fn block_on<F: Future>(future: F) -> Result<F::Output, AioductError> {
            Ok(smol::block_on(future))
        }
    }

    struct LocalBoxSleep {
        inner: Pin<Box<dyn Future<Output = ()>>>,
        _not_send: PhantomData<Rc<()>>,
    }

    impl Future for LocalBoxSleep {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            self.inner.as_mut().poll(cx)
        }
    }

    struct CustomLocalRuntime;

    impl RuntimeCompletion for CustomLocalRuntime {
        type Mode = LocalMode;
        type Sleep = LocalBoxSleep;

        fn now() -> aioduct::MonoTime {
            custom_mono_now()
        }

        fn system_time() -> std::time::SystemTime {
            std::time::SystemTime::now()
        }

        fn sleep(duration: Duration) -> Self::Sleep {
            LocalBoxSleep {
                inner: Box::pin(async move {
                    let _ = smol::Timer::after(duration).await;
                }),
                _not_send: PhantomData,
            }
        }

        fn sleep_until(deadline: aioduct::MonoTime) -> Self::Sleep {
            Self::sleep(deadline.saturating_duration_since(Self::now()))
        }

        fn block_on<F: Future>(future: F) -> Result<F::Output, AioductError> {
            Ok(smol::block_on(future))
        }
    }

    #[test]
    fn custom_send_and_local_runtimes_drive_async_io_encrypted_dns() {
        #[cfg(feature = "dot")]
        {
            let dot = MockDotServer::spawn(&["custom.dot.test"], DotAlpnMode::Dot, |q| {
                match (q.qname_lower.as_str(), q.qtype) {
                    ("dot.custom.test.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
                        name: "dot.custom.test.".to_owned(),
                        ttl: 30,
                        ip: Ipv4Addr::new(192, 0, 2, 160),
                    }]),
                    ("dot.custom.test.", TYPE_HTTPS) => {
                        let mut reply = MockReply::noerror(vec![MockRecord::https_service(
                            "dot.custom.test.",
                            30,
                            1,
                            ".",
                            Vec::new(),
                        )]);
                        reply.additionals = vec![MockRecord::A {
                            name: "dot.custom.test.".to_owned(),
                            ttl: 30,
                            ip: Ipv4Addr::new(192, 0, 2, 160),
                        }];
                        reply
                    }
                    _ => MockReply::nxdomain_with_soa("custom.test.", 30),
                }
            });
            let resolver = DnsResolver::builder()
                .config(
                    DnsConfig::from_name_servers([
                        NameServer::dot(dot.addr(), "custom.dot.test").unwrap()
                    ])
                    .with_lookup_order([LookupSource::Dns])
                    .with_timeout(Duration::from_secs(3))
                    .with_attempts(1)
                    .with_cache_max_entries(0),
                )
                .tls(dot.trusted_connector())
                .build()
                .unwrap();

            for _ in 0..2 {
                let send_addrs = CustomSendRuntime::block_on(
                    resolver
                        .resolve(
                            ResolveRequest::new("dot.custom.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<CustomSendRuntime>(),
                )
                .unwrap()
                .unwrap();
                assert_eq!(
                    send_addrs,
                    vec!["192.0.2.160:443".parse::<SocketAddr>().unwrap()]
                );
            }
            assert_eq!(
                dot.accepted_connections(),
                1,
                "sequential AsyncIoTransport DoT lookups on one custom runtime must reuse 1 TLS connection"
            );

            for _ in 0..2 {
                let local_addrs = CustomLocalRuntime::block_on(
                    resolver
                        .resolve(
                            ResolveRequest::new("dot.custom.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<CustomLocalRuntime>(),
                )
                .unwrap()
                .unwrap();
                assert_eq!(
                    local_addrs,
                    vec!["192.0.2.160:443".parse::<SocketAddr>().unwrap()]
                );
            }
            assert_eq!(
                dot.accepted_connections(),
                2,
                "distinct custom runtime TypeIds isolate their own sequential DoT keep-alive buckets"
            );
            let dot_queries = dot.queries();
            assert_eq!(dot_queries.len(), 4);
            for entry in &dot_queries {
                assert_eq!(entry.sni.as_deref(), Some("custom.dot.test"));
                assert_eq!(entry.alpn.as_deref(), Some(b"dot".as_slice()));
            }
            let send_sb = CustomSendRuntime::block_on(
                resolver
                    .resolve_service_binding(ServiceBindingQuery::https("dot.custom.test.", 443))
                    .drive::<CustomSendRuntime>(),
            )
            .unwrap()
            .unwrap();
            assert_eq!(send_sb.endpoints.len(), 1);
            assert_eq!(
                send_sb.additional_addresses_for("dot.custom.test."),
                &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 160))]
            );
            let local_sb = CustomLocalRuntime::block_on(
                resolver
                    .resolve_service_binding(ServiceBindingQuery::https("dot.custom.test.", 443))
                    .drive::<CustomLocalRuntime>(),
            )
            .unwrap()
            .unwrap();
            assert_eq!(local_sb.endpoints.len(), 1);
            assert_eq!(
                local_sb.additional_addresses_for("dot.custom.test."),
                &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 160))]
            );

            // Custom runtime DoT recovers transparently when a server closes an idle
            // connection after one query (stale reused socket 1-shot retry).
            let dot_oneshot = MockDotServer::spawn_close_after_one(
                &["oneshot.custom.dot"],
                DotAlpnMode::Dot,
                |q| match (q.qname_lower.as_str(), q.qtype) {
                    ("retry.custom.dot.", TYPE_A) => MockReply::noerror(vec![MockRecord::A {
                        name: "retry.custom.dot.".to_owned(),
                        ttl: 30,
                        ip: Ipv4Addr::new(192, 0, 2, 162),
                    }]),
                    _ => MockReply::nxdomain_with_soa("custom.dot.", 30),
                },
            );
            let dot_oneshot_resolver = DnsResolver::builder()
                .config(
                    DnsConfig::from_name_servers([NameServer::dot(
                        dot_oneshot.addr(),
                        "oneshot.custom.dot",
                    )
                    .unwrap()])
                    .with_lookup_order([LookupSource::Dns])
                    .with_timeout(Duration::from_secs(3))
                    .with_attempts(1)
                    .with_cache_max_entries(0),
                )
                .tls(dot_oneshot.trusted_connector())
                .build()
                .unwrap();
            for _ in 0..2 {
                let addrs = CustomSendRuntime::block_on(
                    dot_oneshot_resolver
                        .resolve(
                            ResolveRequest::new("retry.custom.dot.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        )
                        .drive::<CustomSendRuntime>(),
                )
                .unwrap()
                .unwrap();
                assert_eq!(
                    addrs,
                    vec!["192.0.2.162:443".parse::<SocketAddr>().unwrap()]
                );
            }
            assert_eq!(dot_oneshot.accepted_connections(), 2);
        }

        #[cfg(feature = "doh")]
        {
            for (mode, expected_version) in [
                (DohAlpnMode::Http1Only, http::Version::HTTP_11),
                (DohAlpnMode::Http2Only, http::Version::HTTP_2),
            ] {
                let doh = MockDohServer::spawn(&["custom.doh.test"], mode, |req| {
                    match (req.query.qname_lower.as_str(), req.query.qtype) {
                        ("doh.custom.test.", TYPE_A) => {
                            MockDohReply::ok(MockReply::noerror(vec![MockRecord::A {
                                name: "doh.custom.test.".to_owned(),
                                ttl: 30,
                                ip: Ipv4Addr::new(192, 0, 2, 161),
                            }]))
                        }
                        ("doh.custom.test.", TYPE_HTTPS) => {
                            let mut reply = MockReply::noerror(vec![MockRecord::https_service(
                                "doh.custom.test.",
                                30,
                                1,
                                ".",
                                Vec::new(),
                            )]);
                            reply.additionals = vec![MockRecord::A {
                                name: "doh.custom.test.".to_owned(),
                                ttl: 30,
                                ip: Ipv4Addr::new(192, 0, 2, 161),
                            }];
                            MockDohReply::ok(reply)
                        }
                        _ => MockDohReply::ok(MockReply::nxdomain_with_soa("custom.test.", 30)),
                    }
                });
                let resolver = DnsResolver::builder()
                    .config(
                        DnsConfig::from_name_servers([NameServer::doh(
                            doh.addr(),
                            "https://custom.doh.test/dns-query",
                        )
                        .unwrap()])
                        .with_lookup_order([LookupSource::Dns])
                        .with_timeout(Duration::from_secs(3))
                        .with_attempts(1)
                        .with_cache_max_entries(0),
                    )
                    .tls(doh.trusted_connector())
                    .build()
                    .unwrap();

                for _ in 0..2 {
                    let send_addrs = CustomSendRuntime::block_on(
                        resolver
                            .resolve(
                                ResolveRequest::new("doh.custom.test.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<CustomSendRuntime>(),
                    )
                    .unwrap()
                    .unwrap();
                    assert_eq!(
                        send_addrs,
                        vec!["192.0.2.161:443".parse::<SocketAddr>().unwrap()]
                    );
                }
                assert_eq!(
                    doh.accepted_connections(),
                    1,
                    "sequential AsyncIoTransport DoH ({expected_version:?}) lookups on one custom runtime must reuse 1 connection"
                );

                for _ in 0..2 {
                    let local_addrs = CustomLocalRuntime::block_on(
                        resolver
                            .resolve(
                                ResolveRequest::new("doh.custom.test.", 443)
                                    .with_address_family(AddressFamily::Ipv4Only),
                            )
                            .drive::<CustomLocalRuntime>(),
                    )
                    .unwrap()
                    .unwrap();
                    assert_eq!(
                        local_addrs,
                        vec!["192.0.2.161:443".parse::<SocketAddr>().unwrap()]
                    );
                }
                assert_eq!(
                    doh.accepted_connections(),
                    2,
                    "distinct custom runtime TypeIds isolate their own DoH ({expected_version:?}) keep-alive buckets"
                );
                let doh_reqs = doh.requests();
                assert_eq!(doh_reqs.len(), 4);
                for req in &doh_reqs {
                    assert_eq!(req.version, expected_version);
                    assert_eq!(req.sni.as_deref(), Some("custom.doh.test"));
                }
                let send_sb = CustomSendRuntime::block_on(
                    resolver
                        .resolve_service_binding(ServiceBindingQuery::https(
                            "doh.custom.test.",
                            443,
                        ))
                        .drive::<CustomSendRuntime>(),
                )
                .unwrap()
                .unwrap();
                assert_eq!(send_sb.endpoints.len(), 1);
                assert_eq!(
                    send_sb.additional_addresses_for("doh.custom.test."),
                    &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 161))]
                );
                let local_sb = CustomLocalRuntime::block_on(
                    resolver
                        .resolve_service_binding(ServiceBindingQuery::https(
                            "doh.custom.test.",
                            443,
                        ))
                        .drive::<CustomLocalRuntime>(),
                )
                .unwrap()
                .unwrap();
                assert_eq!(local_sb.endpoints.len(), 1);
                assert_eq!(
                    local_sb.additional_addresses_for("doh.custom.test."),
                    &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 161))]
                );
            }
        }

        #[cfg(feature = "doq")]
        {
            let doq =
                MockDoqServer::spawn(&["custom.doq.test"], DoqAlpnMode::Doq, |entry| {
                    match (entry.query.qname_lower.as_str(), entry.query.qtype) {
                        ("doq.custom.test.", TYPE_A) => {
                            MockDoqReply::ok(MockReply::noerror(vec![MockRecord::A {
                                name: "doq.custom.test.".to_owned(),
                                ttl: 30,
                                ip: Ipv4Addr::new(192, 0, 2, 163),
                            }]))
                        }
                        ("doq.custom.test.", TYPE_HTTPS) => {
                            let mut reply = MockReply::noerror(vec![MockRecord::https_service(
                                "doq.custom.test.",
                                30,
                                1,
                                ".",
                                Vec::new(),
                            )]);
                            reply.additionals = vec![MockRecord::A {
                                name: "doq.custom.test.".to_owned(),
                                ttl: 30,
                                ip: Ipv4Addr::new(192, 0, 2, 163),
                            }];
                            MockDoqReply::ok(reply)
                        }
                        _ => MockDoqReply::ok(MockReply::nxdomain_with_soa("custom.test.", 30)),
                    }
                });
            let resolver = DnsResolver::builder()
                .config(
                    DnsConfig::from_name_servers([
                        NameServer::doq(doq.addr(), "custom.doq.test").unwrap()
                    ])
                    .with_lookup_order([LookupSource::Dns])
                    .with_timeout(Duration::from_secs(3))
                    .with_attempts(1)
                    .with_cache_max_entries(0),
                )
                .tls(doq.trusted_connector())
                .build()
                .unwrap();

            let send_addrs = CustomSendRuntime::block_on(
                resolver
                    .resolve(
                        ResolveRequest::new("doq.custom.test.", 443)
                            .with_address_family(AddressFamily::Ipv4Only),
                    )
                    .drive::<CustomSendRuntime>(),
            )
            .unwrap()
            .unwrap();
            assert_eq!(
                send_addrs,
                vec!["192.0.2.163:443".parse::<SocketAddr>().unwrap()]
            );

            let local_addrs = CustomLocalRuntime::block_on(
                resolver
                    .resolve(
                        ResolveRequest::new("doq.custom.test.", 443)
                            .with_address_family(AddressFamily::Ipv4Only),
                    )
                    .drive::<CustomLocalRuntime>(),
            )
            .unwrap()
            .unwrap();
            assert_eq!(
                local_addrs,
                vec!["192.0.2.163:443".parse::<SocketAddr>().unwrap()]
            );

            let send_sb = CustomSendRuntime::block_on(
                resolver
                    .resolve_service_binding(ServiceBindingQuery::https("doq.custom.test.", 443))
                    .drive::<CustomSendRuntime>(),
            )
            .unwrap()
            .unwrap();
            assert_eq!(send_sb.endpoints.len(), 1);
            assert_eq!(
                send_sb.additional_addresses_for("doq.custom.test."),
                &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 163))]
            );

            let local_sb = CustomLocalRuntime::block_on(
                resolver
                    .resolve_service_binding(ServiceBindingQuery::https("doq.custom.test.", 443))
                    .drive::<CustomLocalRuntime>(),
            )
            .unwrap()
            .unwrap();
            assert_eq!(local_sb.endpoints.len(), 1);
            assert_eq!(
                local_sb.additional_addresses_for("doq.custom.test."),
                &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 163))]
            );

            assert_doq_happy_oracle(&doq.queries(), "custom.doq.test");
            assert!(
                doq.wait_for_close_code(DnsQuicKind::DOQ_NO_ERROR, Duration::from_secs(3)),
                "inline DoQ exchanges must send graceful CONNECTION_CLOSE(DOQ_NO_ERROR)"
            );
        }

        #[cfg(feature = "doh3")]
        {
            let doh3 =
                MockDoh3Server::spawn(&["custom.doh3.test"], Doh3AlpnMode::H3, |req| {
                    match (req.query.qname_lower.as_str(), req.query.qtype) {
                        ("doh3.custom.test.", TYPE_A) => {
                            MockDoh3Reply::ok(MockReply::noerror(vec![MockRecord::A {
                                name: "doh3.custom.test.".to_owned(),
                                ttl: 30,
                                ip: Ipv4Addr::new(192, 0, 2, 164),
                            }]))
                        }
                        ("doh3.custom.test.", TYPE_HTTPS) => {
                            let mut reply = MockReply::noerror(vec![MockRecord::https_service(
                                "doh3.custom.test.",
                                30,
                                1,
                                ".",
                                Vec::new(),
                            )]);
                            reply.additionals = vec![MockRecord::A {
                                name: "doh3.custom.test.".to_owned(),
                                ttl: 30,
                                ip: Ipv4Addr::new(192, 0, 2, 164),
                            }];
                            MockDoh3Reply::ok(reply)
                        }
                        _ => MockDoh3Reply::ok(MockReply::nxdomain_with_soa("custom.test.", 30)),
                    }
                });
            let resolver = DnsResolver::builder()
                .config(
                    DnsConfig::from_name_servers([NameServer::doh3(
                        doh3.addr(),
                        "https://custom.doh3.test/dns-query",
                    )
                    .unwrap()])
                    .with_lookup_order([LookupSource::Dns])
                    .with_timeout(Duration::from_secs(3))
                    .with_attempts(1)
                    .with_cache_max_entries(0),
                )
                .tls(doh3.trusted_connector())
                .build()
                .unwrap();

            let send_addrs = CustomSendRuntime::block_on(
                resolver
                    .resolve(
                        ResolveRequest::new("doh3.custom.test.", 443)
                            .with_address_family(AddressFamily::Ipv4Only),
                    )
                    .drive::<CustomSendRuntime>(),
            )
            .unwrap()
            .unwrap();
            assert_eq!(
                send_addrs,
                vec!["192.0.2.164:443".parse::<SocketAddr>().unwrap()]
            );

            let local_addrs = CustomLocalRuntime::block_on(
                resolver
                    .resolve(
                        ResolveRequest::new("doh3.custom.test.", 443)
                            .with_address_family(AddressFamily::Ipv4Only),
                    )
                    .drive::<CustomLocalRuntime>(),
            )
            .unwrap()
            .unwrap();
            assert_eq!(
                local_addrs,
                vec!["192.0.2.164:443".parse::<SocketAddr>().unwrap()]
            );

            let send_sb = CustomSendRuntime::block_on(
                resolver
                    .resolve_service_binding(ServiceBindingQuery::https("doh3.custom.test.", 443))
                    .drive::<CustomSendRuntime>(),
            )
            .unwrap()
            .unwrap();
            assert_eq!(send_sb.endpoints.len(), 1);
            assert_eq!(
                send_sb.additional_addresses_for("doh3.custom.test."),
                &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 164))]
            );

            let local_sb = CustomLocalRuntime::block_on(
                resolver
                    .resolve_service_binding(ServiceBindingQuery::https("doh3.custom.test.", 443))
                    .drive::<CustomLocalRuntime>(),
            )
            .unwrap()
            .unwrap();
            assert_eq!(local_sb.endpoints.len(), 1);
            assert_eq!(
                local_sb.additional_addresses_for("doh3.custom.test."),
                &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 164))]
            );

            assert_doh3_request_oracle(&doh3.requests(), "custom.doh3.test", "/dns-query");
            assert!(
                doh3.wait_for_close_code(
                    aioduct::HttpProtocolError::H3_NO_ERROR,
                    Duration::from_secs(3),
                ),
                "inline DoH3 exchanges must send graceful CONNECTION_CLOSE(H3_NO_ERROR)"
            );
        }
    }
}
