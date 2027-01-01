pub mod alt_svc {
    pub use crate::alt_svc::fuzz_harness::{
        MAX_ALTERNATIVES, ParsedAltSvcEntry, parse_alt_svc, parse_alt_svc_headers, parse_authority,
    };
}

pub mod bandwidth {
    pub use crate::bandwidth::fuzz_harness::{
        FuzzBandwidthLimiterOp, run_bandwidth_limiter_sequence,
    };
    #[cfg(not(target_arch = "wasm32"))]
    pub use crate::bandwidth::fuzz_harness::{
        FuzzBodyFrameSpec, FuzzBodyPollOp, run_bandwidth_body_sequence,
    };
}

#[cfg(not(target_arch = "wasm32"))]
pub mod body {
    pub use crate::body::fuzz_harness::{
        FuzzBodyFrame, run_observation_handle_sequence, run_request_body_sequence,
    };
}

pub mod cache_control {
    pub use crate::cache::fuzz_harness::{
        CacheDirectives, cache_timing, can_store_request, is_response_cacheable,
        parse_cache_control, sanitize_stored_headers, validators_match_for_freshen,
    };
}

pub mod cache_policy {
    pub use crate::cache::fuzz_harness::{
        FuzzCacheLookup, FuzzCachedResponse, FuzzHttpCache, FuzzValidators, can_store_request,
        can_store_response, has_conditional_headers, is_cacheable_method, is_cacheable_status,
        is_response_cacheable, is_unsafe_method, merge_revalidation_headers,
        resolve_same_origin_invalidation_uri, same_origin, vary_contains_star,
    };
}

#[cfg(not(target_arch = "wasm32"))]
pub mod chunk_download {
    pub use crate::chunk_download::fuzz_harness::{
        FuzzAdversarialScenario, FuzzBodyFault, FuzzDeliveryMode, FuzzDriverMode,
        FuzzDriverScenario, FuzzDriverServerMode, FuzzMachineScenario, FuzzOracleScenario,
        FuzzOracleServerMode, FuzzPartSizing, FuzzProbe, FuzzScriptedResponse, FuzzServerValidator,
        FuzzValidator, check_planning_and_header_invariants, check_validator_invariants,
        run_adversarial_download_scenario, run_driver_download_scenario, run_machine_state_fuzz,
        run_oracle_download_scenario,
    };
}

#[cfg(not(target_arch = "wasm32"))]
pub mod client_connection_lifecycle {
    pub use crate::client::connection_lifecycle_fuzz_harness::{
        FuzzDeadlineOp, FuzzDurationSpec, FuzzH1ConnMode, FuzzH1Frame, FuzzH1PollOp,
        FuzzLifecycleErrorKind, FuzzLifecycleOp, FuzzReplayReason,
        run_connection_deadline_sequence, run_h1_body_lifecycle_sequence,
        run_h1_wire_lifecycle_scenario, run_lifecycle_helpers_sequence,
    };
}

#[cfg(not(target_arch = "wasm32"))]
pub mod client_dispatch_machine {
    pub use crate::client::dispatch_machine_fuzz_harness::{
        FuzzDirectStepFault, FuzzDispatchBody, FuzzDispatchProtocolHint, FuzzPooledOutcome,
        check_dispatch_route_plan, check_send_classification_invariants,
        run_direct_connect_sequence,
    };
    pub use crate::client::service_binding_fuzz_harness::fuzz_service_binding_plan;
}

#[cfg(not(target_arch = "wasm32"))]
pub mod client_execute_machine {
    pub use crate::client::execute_machine_fuzz_harness::{
        FuzzBodySpec, FuzzCacheSeed, FuzzExecuteConfig, FuzzHopResponse,
        check_replay_policy_and_budget_invariants, run_execute_machine_sequence,
    };
}

#[cfg(not(target_arch = "wasm32"))]
pub mod client_flow_and_auto_tune {
    pub use crate::client::flow_fuzz_harness::{
        FuzzAddrKind, FuzzAddrSpec, FuzzAddressFamily, FuzzAutoTuneInput, FuzzBodyHintSpec,
        FuzzFlowConfig, FuzzFlowMethod, FuzzFlowOp, FuzzProtocolHint, FuzzRedirectBody,
        FuzzReplayInput, FuzzResolveErrorKind, FuzzResolveInput, FuzzVersionSpec,
        check_address_family_invariants, check_auto_tune_invariants,
        check_request_replay_invariants, check_resolve_invariants, run_request_flow_sequence,
    };
}

#[cfg(not(target_arch = "wasm32"))]
pub mod connect_handshake {
    pub use crate::client::proxy_handshake_fuzz_harness::{
        FuzzConnectAsyncSpec, run_connect_async_handshake,
    };
    pub use crate::proxy::connect_proto::fuzz_harness::{
        MAX_CONNECT_INFORMATIONAL_RESPONSES, MAX_CONNECT_RESPONSE_HEAD,
        MAX_CONNECT_RESPONSE_HEADERS, check_connect_state_machine_chunk_invariance,
        parse_connect_response,
    };
}

pub mod content_range {
    pub use crate::content_range::fuzz_harness::{from_response, is_multipart_byteranges, parse};
}

pub mod decompress {
    #[cfg(feature = "brotli")]
    pub use crate::decompress::fuzz_harness::encode_brotli;
    #[cfg(feature = "gzip")]
    pub use crate::decompress::fuzz_harness::encode_gzip;
    #[cfg(feature = "deflate")]
    pub use crate::decompress::fuzz_harness::encode_zlib_deflate;
    #[cfg(feature = "zstd")]
    pub use crate::decompress::fuzz_harness::encode_zstd;
    pub use crate::decompress::fuzz_harness::{
        FuzzAcceptEncoding, FuzzDecompressError, decompress_slice, parse_content_encodings,
    };
    #[cfg(not(target_arch = "wasm32"))]
    pub use crate::decompress::fuzz_harness::{FuzzStreamOutcome, decompress_streaming_chunks};
}

pub mod digest_auth {
    pub use crate::digest_auth::fuzz_harness::{
        StructuredChallengeSpec, StructuredDigestInput, check_raw_digest_auth,
        check_structured_digest_auth,
    };
}

pub mod digest_fields {
    pub use crate::digest_fields::fuzz_harness::{
        check_byte_sequence_member, check_dictionary_roundtrip, compute_sha256, encode_base64,
        has_content_digest, verify_sha256_content_digest,
    };
}

#[cfg(all(feature = "dns", not(target_arch = "wasm32")))]
pub mod dns_driver_pool {
    pub use crate::dns::driver::pool::fuzz_harness::{
        FuzzFramedMuxOp, FuzzIdleOp, run_framed_mux_sequence, run_sync_and_idle_pool_invariants,
    };
}

#[cfg(all(feature = "dns", not(target_arch = "wasm32")))]
pub mod dns_engine_and_doh_pool {
    pub use crate::dns::driver::doh_pool_fuzz_harness::{
        FuzzH1ReplyKind, FuzzH2PoolOp, run_doh_h1_sequence, run_doh_inline_h2_sequence,
        run_doh_pooled_h2_sequence,
    };
    pub use crate::dns::driver::engine_fuzz_harness::{
        FuzzDnsReplyMode, FuzzDnsServerSpec, FuzzEngineScenario, FuzzMdnsIfProfile,
        FuzzMdnsReplyMode, FuzzMdnsScenario, run_engine_scenario, run_mdns_engine_scenario,
    };
}

pub mod dns_endpoint {
    pub use crate::dns::config::fuzz_harness::{
        FuzzDohEndpoint, parse_doh_endpoint_url, parse_tls_server_name,
    };
}

pub mod dns_framed_proto {
    pub use crate::dns::proto::framed::fuzz_harness::{
        FuzzFramedMachineOp, run_framed_dns_machine_sequence,
    };
}

pub mod dns_pool_conn_proto {
    pub use crate::core::time::MonoTime;
    pub use crate::dns::proto::pool_conn::*;
}

pub mod dns_pool_proto {
    pub use crate::dns::proto::pool::fuzz_harness::{
        FuzzDohPoolOp, FuzzIdlePoolOp, FuzzMuxPoolOp, FuzzPolicyOp, check_attempt_policies,
        run_doh_pool_bucket_sequence, run_idle_pool_bucket_sequence, run_mux_pool_bucket_sequence,
    };
}

pub mod dns_machine {
    pub use crate::AddressFamily;
    pub use crate::AioductError;
    pub use crate::dns::addr_select::{AddressSelectionPolicy, SourceAddressInfo, SourceMobility};
    pub use crate::dns::config::{
        CurrentSystemConfig, DnsConfig, DnssecPolicy, DomainRoute, LookupOptions, LookupSource,
        MdnsPolicy, NameServer, NameServerProtocol, SystemConfigSnapshot, canonicalize_domain,
        parse_doh_endpoint_url, parse_tls_server_name,
    };
    pub use crate::dns::dnssec::MockDnssecCrypto;
    pub use crate::dns::error::{
        DnsError, DnsFramingKind, DnsHttpKind, DnsQuicKind, DnsResponseMismatchKind, DnsTlsKind,
    };
    pub use crate::dns::system_conf::mdns_if::normalize_kame_link_local;
    pub mod time {
        pub use crate::core::time::*;
    }
    pub mod cache {
        pub use crate::dns::cache::*;
    }
    pub mod hosts {
        pub use crate::dns::hosts::*;
    }
    pub mod exchange {
        pub use crate::dns::machine::exchange::*;
    }
    pub mod fuzz_shim {
        pub use crate::dns::machine::fuzz_shim::*;
    }
    pub mod lookup {
        pub use crate::dns::machine::lookup::*;
    }
    pub mod mdns {
        pub use crate::dns::mdns::*;
    }
    pub mod servers {
        pub use crate::dns::servers::*;
    }
    pub mod wire {
        pub use crate::dns::wire::*;
    }
    pub mod service_binding {
        pub use crate::endpoint_discovery::service_binding::*;
    }
    pub mod endpoint_types {
        pub use crate::endpoint_discovery::types::*;
    }
}

pub mod dns_system_conf {
    pub use crate::dns::system_conf::fuzz_harness::{
        StructuredSystemConfInput, check_raw_all, check_structured,
    };
}

pub mod dns_wire {
    pub use crate::dns::wire::fuzz_harness::{
        StructuredWireInput, check_dnssec_rdata, check_name_from_ascii, check_raw_packet,
        check_structured_roundtrip, check_svcb_rdata, check_tcp_framing,
    };
}

pub mod dnssec {
    pub use crate::dns::dnssec::fuzz_harness::{
        check_dnssec_helpers, check_dnssec_nsec_direct, check_dnssec_nsec3_direct,
        check_dnssec_rrsig_and_dnskey_auth, check_dnssec_validator_structured,
        check_dnssec_validator_wire,
    };
}

#[cfg(not(target_arch = "wasm32"))]
pub mod dnssec_lookup {
    pub use crate::dns::machine::dnssec_fuzz_harness::{
        check_dnssec_boundary_prefix_and_referrals, check_dnssec_doh_age_and_raw_wire,
        check_dnssec_resolve_and_failover, check_dnssec_service_binding,
        check_zone_trust_cache_and_config,
    };
}

pub mod doh_response {
    pub use crate::dns::proto::doh::fuzz_harness::{
        DOH_MEDIA_TYPE, MAX_DOH_RESPONSE_BYTES, append_bounded_dns_chunk, finalize_doh_reply,
        is_dns_message_content_type, parse_http_age_secs, validate_doh_content_encoding,
        validate_doh_content_length, validate_doh_response_head,
    };
}

pub mod doh3_proto {
    pub use crate::dns::proto::RetryDisposition;
    pub use crate::dns::proto::doh::DohRequestPhase;
    pub use crate::dns::proto::doh3::fuzz_harness::check_doh3_proto;
    pub use crate::dns::proto::doh3::{
        FUZZ_H3_REQUEST_REJECTED_CODE, classify_doh3_stream_reset_retry,
    };
}

pub mod doq_proto {
    pub use crate::dns::proto::doq::fuzz_harness::check_doq_proto;
}

#[cfg(not(target_arch = "wasm32"))]
pub mod endpoint_membership {
    pub use crate::endpoint_discovery::membership::fuzz_harness::{
        FuzzAddrSpec, FuzzMembershipOp, FuzzOutcomeSpec, run_membership_sequence,
    };
}

#[cfg(not(target_arch = "wasm32"))]
pub mod forward {
    pub use crate::forward::fuzz_harness::{
        FuzzDriverResponseKind, FuzzDriverScenario, FuzzHeaderProtocol, FuzzHookMutation,
        FuzzModSpec, FuzzProtocolHint, check_forward_dispatch_pipeline, check_forward_driver_local,
        check_forward_driver_send, check_forward_mod_internals,
        check_forward_request_headers_and_trailers, check_forward_response_headers_and_body,
        check_request_target_and_scheme,
    };
}

pub mod h2_h3_field_policy {
    pub use crate::h2_h3_field_policy::fuzz_harness::{
        CONNECTION_SPECIFIC_FIELDS, FORBIDDEN_REQUEST_TRAILER_FIELDS, FORBIDDEN_TRAILER_FIELDS,
        FuzzFieldDirection, FuzzFieldProtocol, has_only_te_trailers, is_forbidden_trailer_field,
        is_valid_h2_h3_field_name, is_valid_h2_h3_field_value, validate_headers,
        validate_headers_for_version, validate_trailers,
    };
}

#[cfg(not(target_arch = "wasm32"))]
pub mod h2_peer_settings {
    pub use crate::client::h2_peer_settings_fuzz_harness::{
        DEFAULT_MAX_FRAME_SIZE, FuzzConnectProtocolState, FuzzPeerFrameEvent,
        FuzzPeerFrameObserver, FuzzSettingsDetector, MAX_MAX_FRAME_SIZE,
        check_observer_chunk_independence, check_settings_chunk_independence,
    };
}

pub mod h2_proto_hpack {
    pub use crate::h2_proto::fuzz_harness::{
        FuzzClientConfig, FuzzClientOp, FuzzDynTableOp, FuzzFlowControlOp, FuzzFrameEncodeOp,
        FuzzH2Method, FuzzHeaderField, FuzzHpackField, FuzzHpackIndexing, FuzzHpackOp,
        FuzzRequestHeaderSpec, check_flow_control_invariants, check_frame_roundtrips,
        check_frames_raw, check_headers_invariants, check_hpack_raw, check_hpack_roundtrip,
        check_hpack_static_and_dynamic_table, check_settings_invariants, run_h2_client_sequence,
    };
}

#[cfg(not(target_arch = "wasm32"))]
pub mod h2_transport_lifecycle {
    pub use crate::h2_transport::fuzz_harness::{
        FuzzBodySpec, FuzzControlOp, FuzzDriverOp, FuzzDriverScenario, FuzzErrorSpec,
        FuzzInvariantSpec, FuzzMethod, FuzzTunnelOp, FuzzTunnelScenario,
        run_control_lifecycle_sequence, run_dekker_and_lease_checks, run_driver_lifecycle_sequence,
        run_error_and_debug_invariants, run_tunnel_io_sequence,
    };
}

#[cfg(not(target_arch = "wasm32"))]
pub mod h2c_probe {
    pub use crate::h2c_probe::fuzz_harness::{FuzzH2cOp, run_h2c_probe_sequence};
}

#[cfg(not(target_arch = "wasm32"))]
pub mod h3_admission {
    pub use crate::h3_admission::fuzz_harness::{
        FuzzH3AdmissionOp, check_h3_error_code_and_request_validation, run_h3_admission_sequence,
    };
}

pub mod h3_proto {
    pub use crate::h3_proto::fuzz_harness::{
        FuzzFrameSpec, FuzzSettingSpec, FuzzStreamStep, fuzz_control_and_uni_streams,
        fuzz_control_structured_sequence, fuzz_frame_invariants, fuzz_headers_invariants,
        fuzz_qpack_and_response_stream, fuzz_qpack_invariants, fuzz_request_encode_roundtrip,
        fuzz_settings_invariants, fuzz_stream_and_error_invariants, fuzz_varint_and_framing,
        fuzz_varint_invariants,
    };
}

#[cfg(not(target_arch = "wasm32"))]
pub mod h3_transport_lifecycle {
    pub use crate::h3_transport::fuzz_harness::{
        FuzzConnError, FuzzDriverExit, FuzzDriverOp, FuzzInMemConnOp, FuzzLifecycleOp,
        FuzzOpeningBodyOp, FuzzOwnershipOp, FuzzProtocolCause, FuzzRegistryOp, FuzzResponseFrame,
        FuzzResponseOp, check_lifecycle_error_handshake_and_request,
        check_response_head_validation, run_driver_sequence, run_in_memory_h3_connection_sequence,
        run_lifecycle_sequence, run_opening_body_sequence, run_ownership_sequence,
        run_response_sequence, run_stream_registry_sequence,
    };
}

pub mod h3_uni_stream {
    pub use crate::h3_proto::fuzz_harness::uni_stream::{
        FuzzUniStreamSniffer, H3_CONTROL_STREAM_TYPE, H3_PUSH_STREAM_TYPE,
        H3_QPACK_DECODER_STREAM_TYPE, H3_QPACK_ENCODER_STREAM_TYPE, check_chunk_independence,
        is_push_stream_type,
    };
}

#[cfg(not(target_arch = "wasm32"))]
pub mod happy_eyeballs {
    pub use crate::happy_eyeballs::fuzz_harness::{
        FuzzAddrSpec, FuzzAdmissionSpec, FuzzAttemptOutcome, FuzzCandidateSpec, FuzzDialMode,
        FuzzMachineAdmission, FuzzMachineOp, FuzzParallelGate, FuzzSupervisedCandidateSpec,
        check_interleave, check_pending_tcp_and_attempt_start, run_machine_sequence,
        run_race_candidates_scenario, run_race_supervised_scenario,
    };
}

pub mod http_date {
    #[cfg(not(target_arch = "wasm32"))]
    pub use crate::http_date::fuzz_harness::format_imf_fixdate;
    pub use crate::http_date::fuzz_harness::{
        ParsedDate, assemble_http_date, parse_http_date, parse_strict_http_date_at,
        system_time_to_unix_secs_and_nanos,
    };
}

pub mod http_field {
    pub use crate::http_field::fuzz_harness::{
        directive, is_token, parse_quoted_string_strict, split_unquoted,
    };
}

pub mod message_framing {
    pub use crate::message_framing::fuzz_harness::{
        check_body_length_validator, connection_close, known_h1_content_length,
        normalize_content_length, parse_content_length, response_content_length,
        validate_response_content_length,
    };
}

pub mod message_signatures {
    #[cfg(not(target_arch = "wasm32"))]
    pub use crate::message_signatures::fuzz_harness::{
        FuzzAutomaticSpec, FuzzSignerMode, check_automatic_message_signature,
    };
    pub use crate::message_signatures::fuzz_harness::{
        FuzzComponentSpec, FuzzMessageKind, FuzzVerificationSpec, check_raw_verification,
        check_structured_verification,
    };
}

pub mod multipart {
    pub use crate::multipart::fuzz_harness::{
        buffered_encoded_len, check_boundary, check_header_value, check_part_content_type,
        check_token, escape_disposition_param, into_bytes, into_streaming_bytes, new_deterministic,
        stream_part_from_chunks, validate,
    };
}

#[cfg(not(target_arch = "wasm32"))]
pub mod observer {
    pub use crate::observer::fuzz_harness::{
        FuzzConnectionOp, FuzzContinuationOp, FuzzHostOp, FuzzValueHelperInput,
        check_observer_value_helpers, run_connection_owner_sequence, run_continuation_sequence,
        run_host_observation_sequence,
    };
}

#[cfg(not(target_arch = "wasm32"))]
pub mod pool_coalescing {
    pub use crate::pool::coalescing_fuzz_harness::{
        FuzzCoalescingOp, FuzzRejectionOp, check_san_and_wildcard_invariants,
        run_coalescing_pool_sequence, run_rejections_sequence,
    };
}

#[cfg(not(target_arch = "wasm32"))]
pub mod pool_h2_exchange {
    pub use crate::pool::h2_exchange_fuzz_harness::{
        FuzzExchangeConfig, FuzzExchangeOp, run_exchange_sequence,
    };
}

#[cfg(not(target_arch = "wasm32"))]
pub mod pool_scheduler {
    pub use crate::pool::scheduler_fuzz_harness::{
        FuzzNativeLimits, FuzzNativeOp, FuzzSchedulerLimits, FuzzSchedulerOp, FuzzSupervisorOp,
        FuzzTcpWaitLimits, FuzzTcpWaitOp, run_native_scheduler_sequence, run_scheduler_sequence,
        run_supervisor_sequence, run_tcp_wait_and_race_sequence,
    };
}

#[cfg(feature = "json")]
pub mod problem {
    pub use crate::problem::fuzz_harness::{is_problem_json_content_type, parse_problem_details};
}

#[cfg(not(target_arch = "wasm32"))]
pub mod proxy_connect {
    pub use crate::client::proxy_connect_fuzz_harness::{
        FuzzProxyHopKind, FuzzStepFault, run_proxy_connect_sequence,
    };
}

pub mod proxy_credential {
    pub use crate::proxy_credential::fuzz_harness::{
        basic_auth_header_value, check_basic_auth_invariants, encode_basic_credentials,
        validate_basic_credentials,
    };
}

#[cfg(not(target_arch = "wasm32"))]
pub mod proxy_routing {
    pub use crate::proxy::fuzz_harness::{FuzzProxyProtocolHint, check_proxy_url_and_routing};
}

#[cfg(not(target_arch = "wasm32"))]
pub mod quic_driver {
    pub use crate::quic::fuzz_harness::fuzz_quic_driver;
}

pub mod redirect {
    pub use crate::redirect::fuzz_harness::{
        referer_header_value, resolve_redirect, same_origin, strip_cross_origin_headers,
    };
}

#[cfg(all(feature = "charset", not(target_arch = "wasm32")))]
pub mod response_charset {
    pub use crate::response::fuzz_harness::{
        decode_with_resolved_encoding, extract_media_type_charset, resolve_text_encoding_name,
    };
}

#[cfg(not(target_arch = "wasm32"))]
pub mod response_body_transforms {
    pub use crate::response::body_transforms::fuzz_harness::{
        FuzzCodec, FuzzTransformFrame, run_limited_body_sequence, run_response_decompress_scenario,
    };
}

pub mod retry_after {
    pub use crate::retry::fuzz_harness::{
        FuzzRetryAfterKind, parse_retry_after, parse_retry_after_at, parse_retry_after_kind_with,
    };
}

#[cfg(not(target_arch = "wasm32"))]
pub mod retry_machine {
    pub use crate::request::retry_machine::fuzz_harness::{
        FuzzBodyKind, FuzzClassifierMode, FuzzErrorKind, FuzzRetryStep, FuzzStepOutcome,
        run_retry_machine_sequence,
    };
}

#[cfg(not(target_arch = "wasm32"))]
pub mod socks4 {
    pub use crate::client::proxy_handshake_fuzz_harness::{
        FuzzSocks4AsyncSpec, run_socks4_async_handshake,
    };
    pub use crate::proxy::socks4_proto::fuzz_harness::{
        FuzzDecodedSocks4Request, FuzzSocks4ErrorKind, check_socks4_state_machine_chunk_invariance,
        decode_socks4_request_roundtrip, encode_socks4_request, encode_socks4a_request,
        parse_socks4_reply,
    };
}

#[cfg(not(target_arch = "wasm32"))]
pub mod socks5 {
    pub use crate::client::proxy_handshake_fuzz_harness::{
        FuzzSocks5AsyncSpec, run_socks5_async_handshake,
    };
    pub use crate::proxy::socks5_proto::fuzz_harness::{
        FuzzSocks5AuthMethod, FuzzSocks5BoundAddress, FuzzSocks5Dns, FuzzSocks5ErrorKind,
        check_socks5_state_machine_chunk_invariance, encode_connect_request,
        encode_username_password_request, method_greeting, parse_connect_reply,
        parse_connect_reply_header, parse_full_handshake_replies, parse_method_selection_reply,
        parse_username_password_reply,
    };
}

pub mod structured_fields {
    pub use crate::structured_fields::fuzz_harness::{
        check_dictionary_roundtrip, check_item_roundtrip, check_list_roundtrip,
        parse_dictionary_serialized, parse_item_serialized, parse_list_serialized,
    };
}

pub mod throttle {
    pub use crate::throttle::fuzz_harness::{FuzzThrottleOp, run_rate_limiter_sequence};
}

#[cfg(not(target_arch = "wasm32"))]
pub mod sse_stream {
    pub use crate::sse::stream::fuzz_harness::{
        FuzzSseFrame, run_sse_core_observed_stepwise, run_sse_stream_sequence,
    };
}

#[cfg(not(target_arch = "wasm32"))]
pub mod timeout {
    pub use crate::timeout::fuzz_harness::{
        FuzzBodyEvent, FuzzFirstByteOp, FuzzStallBodyOp, FuzzTimeoutFutureOp, FuzzTimeoutKind,
        FuzzUploadOp, run_first_byte_sequence, run_stall_timeout_body_sequence,
        run_timeout_future_sequence, run_upload_progress_sequence,
    };
}

#[cfg(not(target_arch = "wasm32"))]
pub mod upgrade {
    pub use crate::upgrade::fuzz_harness::{
        FuzzChannelOp, FuzzDriverOp, FuzzDriverScenario, FuzzH2ConnectScenario, FuzzHandoffOp,
        FuzzHandoffSpec, FuzzLocalHandoffScenario, FuzzMockIoConfig, FuzzObservationScenario,
        FuzzStreamOp, run_driver_and_drop_order_sequence, run_h2_extended_connect_sequence,
        run_local_handoff_sequence, run_observation_sequence,
    };
}

#[cfg(not(target_arch = "wasm32"))]
pub mod wasmtime_policy {
    pub use crate::wasmtime::policy_core::fuzz_harness::{
        check_header_and_limit_invariants, check_origin_policy_invariants,
    };
}
