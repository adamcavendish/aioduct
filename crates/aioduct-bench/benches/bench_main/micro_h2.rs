use std::hint::black_box;
use std::time::Duration;

use bytes::Bytes;
use criterion::{Criterion, Throughput, criterion_group};
use http::header::HeaderName;
use http::{Method, Request, Version};

fn sample_request(uri: &str) -> Request<()> {
    Request::builder()
        .method("GET")
        .uri(uri)
        .version(Version::HTTP_2)
        .header("user-agent", "aioduct-bench/0.2.6")
        .header("accept", "application/json, text/plain;q=0.9, */*;q=0.8")
        .header("accept-encoding", "gzip, deflate, br, zstd")
        .header("accept-language", "en-US,en;q=0.9")
        .header("cache-control", "no-cache")
        .header(
            "authorization",
            "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.bench",
        )
        .header("cookie", "sid=short-token")
        .header("x-tenant-id", "tenant-acme-prod-01")
        .header("x-client-version", "2026.12.25")
        .header("x-trace-id", "0192837465abcdef0192837465abcdef")
        .body(())
        .unwrap()
}

fn bench_hpack_request_encode_steady(c: &mut Criterion) {
    let req = sample_request("https://api.example.com/v1/resources/items");
    let mut encoder = aioduct::__bench::BenchHpackEncoder::new();
    // Warm up dynamic table to steady state.
    let _ = encoder.encode_request(&req);

    let mut group = c.benchmark_group("micro_h2/hpack_encode");
    group.bench_function("steady_12_headers", |b| {
        b.iter(|| black_box(encoder.encode_request(black_box(&req))));
    });
    group.finish();
}

fn bench_hpack_request_encode_query_paths(c: &mut Criterion) {
    let requests: Vec<Request<()>> = (0..64)
        .map(|i| {
            sample_request(&format!(
                "https://api.example.com/v1/search?cursor=opaque-token-{i:04}&limit=50&filter=active"
            ))
        })
        .collect();

    let mut group = c.benchmark_group("micro_h2/hpack_encode");
    group.throughput(Throughput::Elements(requests.len() as u64));
    group.bench_function("query_paths_x64", |b| {
        let mut encoder = aioduct::__bench::BenchHpackEncoder::new();
        for req in &requests {
            let _ = encoder.encode_request(req);
        }
        b.iter(|| {
            let mut total_bytes = 0usize;
            for req in &requests {
                total_bytes += encoder.encode_request(black_box(req));
            }
            black_box(total_bytes)
        });
    });
    group.finish();
}

fn bench_hpack_response_decode_steady(c: &mut Criterion) {
    let mut enc = aioduct::__bench::BenchHpackEncoder::new();
    let fields: &[(&[u8], &[u8])] = &[
        (b":status", b"200"),
        (b"content-type", b"application/json; charset=utf-8"),
        (b"content-length", b"4096"),
        (
            b"cache-control",
            b"public, max-age=60, stale-while-revalidate=30",
        ),
        (b"etag", b"\"bench-v1-abcdef0123456789\""),
        (b"vary", b"accept-encoding, origin"),
        (b"server", b"aioduct-bench/1.0"),
        (b"date", b"Fri, 25 Dec 2026 00:00:00 GMT"),
        (
            b"strict-transport-security",
            b"max-age=31536000; includeSubDomains",
        ),
        (b"x-request-id", b"req-0192837465abcdef"),
        (b"x-ratelimit-limit", b"1000"),
        (b"x-ratelimit-remaining", b"998"),
    ];
    // First block populates dynamic table; second block reflects steady-state indexed traffic.
    let init_block = enc.encode_raw_fields(fields);
    let steady_block = enc.encode_raw_fields(fields);

    let mut group = c.benchmark_group("micro_h2/hpack_decode");
    group.bench_function("literal_12_headers", |b| {
        b.iter(|| {
            let mut dec = aioduct::__bench::BenchHpackDecoder::new();
            black_box(dec.decode_response(black_box(&init_block)))
        });
    });
    group.bench_function("steady_indexed_12_headers", |b| {
        let mut dec = aioduct::__bench::BenchHpackDecoder::new();
        let _ = dec.decode_response(&init_block);
        b.iter(|| black_box(dec.decode_response(black_box(&steady_block))));
    });
    group.finish();
}

fn bench_h2_proto_roundtrip_control_and_data(c: &mut Criterion) {
    let mut req = sample_request("https://api.example.com/v1/items");
    *req.method_mut() = Method::POST;
    let body = vec![b'a'; 4096];
    let mut proto = aioduct::__bench::BenchH2Proto::new();

    let mut group = c.benchmark_group("micro_h2/proto");
    group.throughput(Throughput::Bytes(body.len() as u64));
    group.bench_function("roundtrip_control_and_4k_data", |b| {
        b.iter(|| black_box(proto.roundtrip_control_and_data(black_box(&req), black_box(&body))));
    });
    group.finish();
}

fn bench_h2_proto_upload_small_chunks(c: &mut Criterion) {
    let req = Request::builder()
        .method("POST")
        .uri("https://api.example.com/v1/upload")
        .version(Version::HTTP_2)
        .header("content-type", "application/octet-stream")
        .body(())
        .unwrap();
    let chunks: Vec<Bytes> = (0..64).map(|_| Bytes::from_static(&[b'u'; 256])).collect();
    let total_bytes: u64 = chunks.iter().map(|chunk| chunk.len() as u64).sum();
    let mut proto = aioduct::__bench::BenchH2Proto::new();

    let mut group = c.benchmark_group("micro_h2/proto");
    group.throughput(Throughput::Bytes(total_bytes));
    group.bench_function("upload_64x256b_chunks", |b| {
        b.iter(|| black_box(proto.upload_small_chunks(black_box(&req), black_box(&chunks))));
    });
    group.bench_function("upload_64x256b_chunks_coalesced", |b| {
        b.iter(|| {
            black_box(proto.upload_small_chunks_coalesced(black_box(&req), black_box(&chunks)))
        });
    });
    group.finish();
}

fn bench_field_policy_forbidden_trailers(c: &mut Criterion) {
    let names = [
        HeaderName::from_static("grpc-status"),
        HeaderName::from_static("grpc-message"),
        HeaderName::from_static("x-checksum-sha256"),
        HeaderName::from_static("etag"),
        HeaderName::from_static("content-length"),
        HeaderName::from_static("www-authenticate"),
        HeaderName::from_static("accept"),
        HeaderName::from_static("x-custom-trailer"),
    ];
    let refs: Vec<&HeaderName> = names.iter().collect();

    let mut group = c.benchmark_group("micro_h2/field_policy");
    group.bench_function("forbidden_trailer_check_x8", |b| {
        b.iter(|| {
            black_box(aioduct::__bench::count_forbidden_trailers(
                black_box(&refs),
                aioduct::__bench::BenchFieldDirection::Request,
            ))
        });
    });
    group.finish();
}

criterion_group! {
    name = benches;
    config = Criterion::default().measurement_time(Duration::from_secs(5));
    targets =
        bench_hpack_request_encode_steady,
        bench_hpack_request_encode_query_paths,
        bench_hpack_response_decode_steady,
        bench_h2_proto_roundtrip_control_and_data,
        bench_h2_proto_upload_small_chunks,
        bench_field_policy_forbidden_trailers,
}
