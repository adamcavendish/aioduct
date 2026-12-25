use criterion::{Criterion, Throughput, criterion_group};

use aioduct_bench::BODY_64K;

use super::shared::{
    AIODUCT_H1, AIODUCT_H2, RT, bench_h2_config, h1_1m_url, h1_64k_url, h1_small_url, h2c_64k_url,
    h2c_small_url,
};

// ── Small body ───────────────────────────────────────────────────────────────

fn bench_runtime_get_small(c: &mut Criterion) {
    let url = h1_small_url();
    let mut group = c.benchmark_group("runtime/get_small");
    group.bench_function("tokio", |b| {
        b.to_async(&*RT).iter(|| async {
            AIODUCT_H1
                .get(&url)
                .unwrap()
                .send()
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap()
        });
    });
    group.bench_function("smol", |b| {
        let client = aioduct::SmolClient::new();
        b.iter(|| {
            smol::block_on(async {
                client
                    .get(&url)
                    .unwrap()
                    .send()
                    .await
                    .unwrap()
                    .bytes()
                    .await
                    .unwrap()
            })
        });
    });
    group.bench_function("compio", |b| {
        let client = aioduct::CompioClient::new();
        let rt = compio_runtime::Runtime::new().unwrap();
        b.iter(|| {
            rt.block_on(async {
                client
                    .get(&url)
                    .unwrap()
                    .send()
                    .await
                    .unwrap()
                    .bytes()
                    .await
                    .unwrap()
            });
        });
    });
    group.finish();
}

// ── 64K body ─────────────────────────────────────────────────────────────────

fn bench_runtime_get_64k(c: &mut Criterion) {
    let url = h1_64k_url();
    let mut group = c.benchmark_group("runtime/get_64k");
    group.bench_function("tokio", |b| {
        b.to_async(&*RT).iter(|| async {
            AIODUCT_H1
                .get(&url)
                .unwrap()
                .send()
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap()
        });
    });
    group.bench_function("smol", |b| {
        let client = aioduct::SmolClient::new();
        b.iter(|| {
            smol::block_on(async {
                client
                    .get(&url)
                    .unwrap()
                    .send()
                    .await
                    .unwrap()
                    .bytes()
                    .await
                    .unwrap()
            })
        });
    });
    group.bench_function("compio", |b| {
        let client = aioduct::CompioClient::new();
        let rt = compio_runtime::Runtime::new().unwrap();
        b.iter(|| {
            rt.block_on(async {
                client
                    .get(&url)
                    .unwrap()
                    .send()
                    .await
                    .unwrap()
                    .bytes()
                    .await
                    .unwrap()
            });
        });
    });
    group.finish();
}

// ── 1M body ──────────────────────────────────────────────────────────────────

fn bench_runtime_get_1m(c: &mut Criterion) {
    let url = h1_1m_url();
    let mut group = c.benchmark_group("runtime/get_1m");
    group.bench_function("tokio", |b| {
        b.to_async(&*RT).iter(|| async {
            AIODUCT_H1
                .get(&url)
                .unwrap()
                .send()
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap()
        });
    });
    group.bench_function("smol", |b| {
        let client = aioduct::SmolClient::new();
        b.iter(|| {
            smol::block_on(async {
                client
                    .get(&url)
                    .unwrap()
                    .send()
                    .await
                    .unwrap()
                    .bytes()
                    .await
                    .unwrap()
            })
        });
    });
    group.bench_function("compio", |b| {
        let client = aioduct::CompioClient::new();
        let rt = compio_runtime::Runtime::new().unwrap();
        b.iter(|| {
            rt.block_on(async {
                client
                    .get(&url)
                    .unwrap()
                    .send()
                    .await
                    .unwrap()
                    .bytes()
                    .await
                    .unwrap()
            });
        });
    });
    group.finish();
}

// ── HTTP/2 cross-runtime ─────────────────────────────────────────────────────

fn bench_runtime_h2_get_small(c: &mut Criterion) {
    let url = h2c_small_url();
    let mut group = c.benchmark_group("runtime/h2_get_small");
    group.bench_function("tokio", |b| {
        b.to_async(&*RT).iter(|| async {
            AIODUCT_H2
                .get(&url)
                .unwrap()
                .h2c_prior_knowledge()
                .send()
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap()
        });
    });
    group.bench_function("smol", |b| {
        let client = aioduct::SmolClient::builder()
            .http2(bench_h2_config())
            .build()
            .unwrap();
        b.iter(|| {
            smol::block_on(async {
                client
                    .get(&url)
                    .unwrap()
                    .h2c_prior_knowledge()
                    .send()
                    .await
                    .unwrap()
                    .bytes()
                    .await
                    .unwrap()
            })
        });
    });
    group.bench_function("compio", |b| {
        let client = aioduct::CompioClient::builder()
            .http2(bench_h2_config())
            .build()
            .unwrap();
        let rt = compio_runtime::Runtime::new().unwrap();
        b.iter(|| {
            rt.block_on(async {
                client
                    .get(&url)
                    .unwrap()
                    .h2c_prior_knowledge()
                    .send()
                    .await
                    .unwrap()
                    .bytes()
                    .await
                    .unwrap()
            });
        });
    });
    group.finish();
}

fn bench_runtime_h2_download_64k(c: &mut Criterion) {
    let url = h2c_64k_url();
    let mut group = c.benchmark_group("runtime/h2_download_64k");
    group.throughput(Throughput::Bytes(BODY_64K as u64));
    group.sample_size(50);
    group.bench_function("tokio", |b| {
        b.to_async(&*RT).iter(|| async {
            AIODUCT_H2
                .get(&url)
                .unwrap()
                .h2c_prior_knowledge()
                .send()
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap()
        });
    });
    group.bench_function("smol", |b| {
        let client = aioduct::SmolClient::builder()
            .http2(bench_h2_config())
            .build()
            .unwrap();
        b.iter(|| {
            smol::block_on(async {
                client
                    .get(&url)
                    .unwrap()
                    .h2c_prior_knowledge()
                    .send()
                    .await
                    .unwrap()
                    .bytes()
                    .await
                    .unwrap()
            })
        });
    });
    group.bench_function("compio", |b| {
        let client = aioduct::CompioClient::builder()
            .http2(bench_h2_config())
            .build()
            .unwrap();
        let rt = compio_runtime::Runtime::new().unwrap();
        b.iter(|| {
            rt.block_on(async {
                client
                    .get(&url)
                    .unwrap()
                    .h2c_prior_knowledge()
                    .send()
                    .await
                    .unwrap()
                    .bytes()
                    .await
                    .unwrap()
            });
        });
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_runtime_get_small,
    bench_runtime_get_64k,
    bench_runtime_get_1m,
    bench_runtime_h2_get_small,
    bench_runtime_h2_download_64k,
);
