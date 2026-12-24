use super::super::*;
use super::with_url;

#[test]
fn display_formats() {
    assert_eq!(AioductError::Timeout.to_string(), "request timeout");
    assert!(
        AioductError::TooManyRedirects(10)
            .to_string()
            .contains("10")
    );
    assert!(
        AioductError::HttpsOnly("http".into())
            .to_string()
            .contains("http")
    );
}

#[test]
fn send_error_accessors() {
    let uri: Uri = "http://example.com/path".parse().unwrap();
    let err = with_url(AioductError::Timeout, uri.clone());
    assert_eq!(err.url(), Some(&uri));
    assert!(err.is_timeout());
    assert!(!err.is_connect());
    assert!(!err.is_status());
    assert!(!err.is_redirect());
    assert_eq!(err.status(), None);
}

#[test]
fn send_error_status_variant() {
    let uri: Uri = "http://example.com/".parse().unwrap();
    let err = with_url(AioductError::Status(http::StatusCode::NOT_FOUND), uri);
    assert!(err.is_status());
    assert_eq!(err.status(), Some(http::StatusCode::NOT_FOUND));
    assert!(!err.is_timeout());
}

#[test]
fn send_error_connect_variant() {
    let uri: Uri = "http://example.com/".parse().unwrap();
    let err = with_url(AioductError::ConnectTimeout, uri);
    assert!(err.is_connect());
    assert!(err.is_timeout());
}

#[test]
fn remote_addr_error_preserves_inner_classification() {
    let remote_addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
    let err = AioductError::Io(IoError::new(
        std::io::ErrorKind::ConnectionRefused,
        "refused",
    ))
    .with_remote_addr(remote_addr);

    assert_eq!(err.remote_addr(), Some(remote_addr));
    assert!(err.is_connect());
    assert!(!err.is_timeout());
    assert!(err.root_cause().is::<AioductError>());
    assert_eq!(err.root_cause().to_string(), "I/O error: refused");
}

#[test]
fn send_error_remote_addr_delegates_to_inner_error() {
    let uri: Uri = "http://example.com/".parse().unwrap();
    let remote_addr: SocketAddr = "127.0.0.1:80".parse().unwrap();
    let err = with_url(
        AioductError::ConnectTimeout.with_remote_addr(remote_addr),
        uri,
    );

    assert_eq!(err.remote_addr(), Some(remote_addr));
    assert!(err.is_connect());
    assert!(err.is_timeout());
}

#[test]
fn send_error_redirect_variant() {
    let uri: Uri = "http://example.com/".parse().unwrap();
    let err = with_url(AioductError::Redirect("no location".into()), uri);
    assert!(err.is_redirect());
}

#[test]
fn send_error_display() {
    let uri: Uri = "http://example.com/path".parse().unwrap();
    let err = with_url(AioductError::Timeout, uri);
    let msg = err.to_string();
    assert!(msg.contains("request timeout"));
    assert!(msg.contains("example.com"));
}

#[test]
fn send_error_source() {
    use std::error::Error as StdError;
    let uri: Uri = "http://example.com/".parse().unwrap();
    let err = with_url(AioductError::Timeout, uri);
    let source = err.source().expect("Context must expose Error::source()");
    assert_eq!(
        source.downcast_ref::<AioductError>(),
        Some(&AioductError::Timeout),
        "Context Error::source() must return &AioductError, not &Box<AioductError>"
    );
}

#[test]
fn tls_error_value_payload_has_no_boxed_source() {
    use std::error::Error as StdError;

    let err = AioductError::Tls(crate::tls::TlsError::Handshake {
        message: "handshake failed".to_owned(),
    });
    assert!(err.source().is_none());
    assert_eq!(
        err.root_cause().to_string(),
        "TLS handshake error: handshake failed"
    );
}

#[test]
fn send_error_root_cause_forwards_to_innermost_aioduct_error() {
    let uri: Uri = "http://example.com/".parse().unwrap();
    let err = with_url(
        AioductError::Io(IoError::new(
            std::io::ErrorKind::ConnectionReset,
            "peer reset",
        )),
        uri,
    );

    assert!(err.root_cause().is::<AioductError>());
    assert_eq!(err.root_cause().to_string(), "I/O error: peer reset");
}

#[test]
fn send_error_display_redacts_url_credentials() {
    let uri: Uri = "http://user:password@example.com/path".parse().unwrap();
    let err = with_url(
        AioductError::BodyStream {
            message: "upstream body failed".to_owned(),
        },
        uri,
    );

    let display = err.to_string();
    assert!(display.contains("upstream body failed"));
    assert!(display.contains("http://[redacted]@example.com/path"));
    assert!(!display.contains("user:password"));
}

#[test]
fn error_from_http_error_maps_each_kind() {
    // Invalid header name
    let bad_header_name = http::Request::builder()
        .method("GET")
        .header("bad\nheader", "value")
        .body(())
        .unwrap_err();
    let err = AioductError::from(bad_header_name);
    assert!(matches!(err, AioductError::InvalidHeader(_)));
    assert!(!err.is_closed());

    // Invalid header value
    let bad_header_val = http::Request::builder()
        .header("x-test", "bad\nvalue")
        .body(())
        .unwrap_err();
    assert!(matches!(
        AioductError::from(bad_header_val),
        AioductError::InvalidHeader(_)
    ));

    // Invalid URI
    let bad_uri = http::Request::builder()
        .uri("http://[::1")
        .body(())
        .unwrap_err();
    assert!(matches!(
        AioductError::from(bad_uri),
        AioductError::InvalidUrl(_)
    ));

    // Invalid URI parts
    let mut parts = http::uri::Parts::default();
    parts.scheme = Some("http".parse().unwrap());
    let bad_parts: http::Error = http::Uri::from_parts(parts).unwrap_err().into();
    assert!(matches!(
        AioductError::from(bad_parts),
        AioductError::InvalidUrl(_)
    ));

    // Invalid method
    let bad_method = http::Request::builder()
        .method("BAD METHOD")
        .body(())
        .unwrap_err();
    assert!(matches!(
        AioductError::from(bad_method),
        AioductError::InvalidMethod(_)
    ));

    // Invalid status code
    let bad_status = http::Response::builder().status(99).body(()).unwrap_err();
    assert!(matches!(
        AioductError::from(bad_status).http_protocol(),
        Some(HttpProtocolError::Parse { .. })
    ));
}

#[test]
fn display_all_variants() {
    assert!(
        AioductError::ConnectTimeout
            .to_string()
            .contains("connect timeout")
    );
    assert!(
        AioductError::ReadTimeout
            .to_string()
            .contains("read timeout")
    );
    assert!(
        AioductError::InvalidUrl("bad".into())
            .to_string()
            .contains("bad")
    );
    assert!(
        AioductError::InvalidMethod("BAD".into())
            .to_string()
            .contains("BAD")
    );
    assert!(
        AioductError::InvalidHeader("hdr".into())
            .to_string()
            .contains("hdr")
    );
    assert!(
        AioductError::Tls(crate::tls::TlsError::Handshake {
            message: "tls err".to_owned(),
        })
        .to_string()
        .contains("TLS handshake error: tls err")
    );
    assert_eq!(
        AioductError::DecodedSizeExceeded { limit_bytes: 1024 }.to_string(),
        "decompressed body exceeds max size of 1024 bytes"
    );
    #[cfg(any(not(target_arch = "wasm32"), feature = "__fuzz"))]
    assert!(
        AioductError::Dns(crate::dns::DnsError::Entropy {
            os_code: None,
            message: "csprng err".to_owned(),
        })
        .to_string()
        .contains("DNS cryptographic RNG failed: csprng err")
    );
    assert!(
        AioductError::BodyEncode {
            kind: BodyEncodeKind::Json,
            message: "nan".into(),
        }
        .to_string()
        .contains("JSON")
    );
    assert!(
        AioductError::BodyDecode {
            kind: BodyDecodeKind::Decompress {
                encoding: DecompressEncoding::Gzip,
                io_kind: std::io::ErrorKind::InvalidData,
            },
            message: "corrupt".into(),
        }
        .to_string()
        .contains("gzip decompression")
    );
    assert!(
        AioductError::BodyStream {
            message: "stream broken".into(),
        }
        .to_string()
        .contains("stream broken")
    );
    assert!(
        AioductError::Entropy {
            os_code: Some(38),
            message: "getrandom failed".into(),
        }
        .to_string()
        .contains("getrandom failed")
    );
    let from_gr = AioductError::from_getrandom(getrandom::Error::UNSUPPORTED);
    assert!(matches!(
        from_gr,
        AioductError::Entropy { os_code: None, .. }
    ));
    assert!(!from_gr.to_string().is_empty());
    assert!(
        AioductError::Internal {
            message: "invariant",
        }
        .to_string()
        .contains("invariant")
    );
    let io_err = IoError::from(std::io::Error::other("io"));
    assert!(AioductError::Io(io_err).to_string().contains("io"));
}

#[test]
fn error_debug_format() {
    let err = AioductError::Timeout;
    let dbg = format!("{:?}", err);
    assert!(dbg.contains("Timeout"));
}

#[test]
fn aioduct_error_clone_eq_and_source_contract() {
    use std::error::Error as StdError;

    let url: Uri = "https://example.com/test".parse().unwrap();
    let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
    let samples = vec![
        AioductError::HttpProtocol(HttpProtocolError::Protocol {
            version: Some(HttpProtocolVersion::Http1),
            message: "bad frame".to_owned(),
        }),
        AioductError::Io(IoError::new(
            std::io::ErrorKind::ConnectionRefused,
            "refused",
        )),
        AioductError::Tls(crate::tls::TlsError::PemEmpty),
        AioductError::Timeout,
        AioductError::ConnectTimeout,
        AioductError::ReadTimeout,
        AioductError::SseEventTooLarge { limit_bytes: 64 },
        AioductError::DecodedSizeExceeded { limit_bytes: 128 },
        AioductError::DownloadTooLarge {
            limit_bytes: 256,
            actual_bytes: Some(512),
        },
        AioductError::WriteTimeout,
        AioductError::IncompatibleAddressFamily,
        AioductError::EndpointDiscovery {
            kind: EndpointDiscoveryErrorKind::ServFail,
            message: "servfail".to_owned(),
        },
        AioductError::NoAvailableEndpoints {
            reason: NoEndpointsReason::ConfirmedEmpty,
        },
        AioductError::InvalidUrl("bad url".to_owned()),
        AioductError::InvalidMethod("BAD".to_owned()),
        AioductError::Status(http::StatusCode::BAD_GATEWAY),
        AioductError::Redirect("missing location".to_owned()),
        AioductError::TooManyRedirects(10),
        AioductError::HttpsOnly("http".to_owned()),
        AioductError::InvalidHeader("bad header".to_owned()),
        AioductError::BodyEncode {
            kind: BodyEncodeKind::Form,
            message: "encode failed".to_owned(),
        },
        AioductError::BodyDecode {
            kind: BodyDecodeKind::Json {
                category: JsonErrorCategory::Syntax,
                line: 1,
                column: 2,
            },
            message: "syntax error".to_owned(),
        },
        AioductError::BodyStream {
            message: "stream failed".to_owned(),
        },
        AioductError::Unsupported("not supported".to_owned()),
        AioductError::ZeroLimit { field: "max_bytes" },
        AioductError::InvalidConfig {
            field: "http2.max_frame_size",
            message: "must be between 16384 and 16777215".to_owned(),
        },
        AioductError::InvalidConfig {
            field: "http2.initial_connection_window_size",
            message: "must be between 65535 and 2147483647".to_owned(),
        },
        AioductError::PoolLimit {
            kind: PoolLimitKind::MaxWaiters,
            limit: Some(8),
        },
        AioductError::PoolWaitTimeout,
        AioductError::BlockingInAsyncRuntime,
        AioductError::BlockingSessionPoisoned,
        AioductError::BlockingNestedSession,
        AioductError::Proxy(crate::proxy::ProxyError::EmptyChain),
        AioductError::MessageSignature(
            crate::message_signatures::MessageSignatureError::InvalidLabel("bad sig".to_owned()),
        ),
        AioductError::ChunkDownload(ChunkDownloadError::UnexpectedMultipartByteRanges),
        AioductError::Entropy {
            os_code: Some(38),
            message: "enosys".to_owned(),
        },
        AioductError::Entropy {
            os_code: None,
            message: "enosys".to_owned(),
        },
        AioductError::Internal {
            message: "invariant violated",
        },
        AioductError::Timeout.with_url(url).with_remote_addr(addr),
    ];

    for (i, err) in samples.iter().enumerate() {
        assert_eq!(err.clone(), *err);
        assert!(!err.to_string().is_empty());
        assert!(
            err.root_cause().is::<AioductError>(),
            "root_cause() must always be an AioductError: {err:?}"
        );
        let expect_source = matches!(err, AioductError::Context { .. });
        assert_eq!(
            err.source().is_some(),
            expect_source,
            "only Context may expose Error::source(): {err:?}"
        );
        if let Some(source) = err.source() {
            assert!(
                source.is::<AioductError>(),
                "Context Error::source() must downcast directly to AioductError: {err:?}"
            );
        }
        for (j, other) in samples.iter().enumerate() {
            assert_eq!(i == j, err == other);
        }
    }
}

#[test]
fn codec_error_helpers_and_kinds_clone_eq_display() {
    let utf8_err = std::str::from_utf8(std::hint::black_box(b"ok\xff")).unwrap_err();
    let decoded = AioductError::from_utf8_decode_error(&utf8_err);
    assert!(matches!(
        decoded,
        AioductError::BodyDecode {
            kind: BodyDecodeKind::Utf8 {
                valid_up_to: 2,
                error_len: Some(1),
            },
            ..
        }
    ));
    assert!(decoded.to_string().contains("UTF-8"));

    #[cfg(feature = "json")]
    {
        struct FailSerialize;
        impl serde::Serialize for FailSerialize {
            fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("cannot serialize"))
            }
        }
        let enc_err = serde_json::to_vec(&FailSerialize).unwrap_err();
        let enc = AioductError::from_serde_json_encode_error(&enc_err);
        assert!(matches!(
            enc,
            AioductError::BodyEncode {
                kind: BodyEncodeKind::Json,
                ..
            }
        ));
        assert!(enc.to_string().contains("JSON"));

        let dec_err = serde_json::from_str::<serde_json::Value>("{bad").unwrap_err();
        let dec = AioductError::from_serde_json_decode_error(&dec_err);
        assert!(matches!(
            dec,
            AioductError::BodyDecode {
                kind: BodyDecodeKind::Json {
                    category: JsonErrorCategory::Syntax,
                    line: 1,
                    ..
                },
                ..
            }
        ));
        assert!(dec.to_string().contains("JSON"));
    }

    let encode_kinds = [
        BodyEncodeKind::Json,
        BodyEncodeKind::Form,
        BodyEncodeKind::Query,
    ];
    for (i, kind) in encode_kinds.iter().enumerate() {
        assert!(!kind.to_string().is_empty());
        for (j, other) in encode_kinds.iter().enumerate() {
            assert_eq!(i == j, kind == other);
        }
    }

    let decode_kinds = [
        BodyDecodeKind::Utf8 {
            valid_up_to: 0,
            error_len: Some(1),
        },
        BodyDecodeKind::Utf8 {
            valid_up_to: 1,
            error_len: None,
        },
        BodyDecodeKind::Json {
            category: JsonErrorCategory::Io,
            line: 1,
            column: 1,
        },
        BodyDecodeKind::Json {
            category: JsonErrorCategory::Syntax,
            line: 1,
            column: 1,
        },
        BodyDecodeKind::Json {
            category: JsonErrorCategory::Data,
            line: 1,
            column: 1,
        },
        BodyDecodeKind::Json {
            category: JsonErrorCategory::Eof,
            line: 1,
            column: 1,
        },
        BodyDecodeKind::Decompress {
            encoding: DecompressEncoding::Gzip,
            io_kind: std::io::ErrorKind::InvalidData,
        },
        BodyDecodeKind::Decompress {
            encoding: DecompressEncoding::Deflate,
            io_kind: std::io::ErrorKind::InvalidData,
        },
        BodyDecodeKind::Decompress {
            encoding: DecompressEncoding::Brotli,
            io_kind: std::io::ErrorKind::InvalidData,
        },
        BodyDecodeKind::Decompress {
            encoding: DecompressEncoding::Zstd,
            io_kind: std::io::ErrorKind::InvalidData,
        },
    ];
    for (i, kind) in decode_kinds.iter().enumerate() {
        assert!(!kind.to_string().is_empty());
        for (j, other) in decode_kinds.iter().enumerate() {
            assert_eq!(i == j, kind == other);
        }
    }
}
