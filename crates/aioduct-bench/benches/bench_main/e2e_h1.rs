use std::time::Duration;

use bytes::Bytes;
use criterion::{Criterion, Throughput, criterion_group};

use aioduct_bench::{BODY_1M, BODY_64K};

use super::shared::{
    AIODUCT_H1, HYPER_UTIL_H1, ISAHC, REQWEST, RT, h1_1m_url, h1_64k_url, h1_echo_url, h1_small_url,
};

fn bench_h1_get(c: &mut Criterion) {
    let url = h1_small_url();
    let mut group = c.benchmark_group("e2e_h1/get_small");
    group.bench_function("aioduct", |b| {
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
    group.bench_function("reqwest", |b| {
        b.to_async(&*RT).iter(|| async {
            REQWEST
                .get(&url)
                .send()
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap()
        });
    });
    group.bench_function("hyper_util", |b| {
        let uri: http::Uri = url.parse().unwrap();
        b.to_async(&*RT).iter(|| {
            let c = HYPER_UTIL_H1.clone();
            let u = uri.clone();
            async move {
                let resp = c.get(u).await.unwrap();
                http_body_util::BodyExt::collect(resp.into_body())
                    .await
                    .unwrap()
                    .to_bytes()
            }
        });
    });
    #[cfg(not(target_env = "musl"))]
    group.bench_function("isahc", |b| {
        b.to_async(&*RT).iter(|| {
            let c = ISAHC.clone();
            let url = url.clone();
            async move {
                let mut resp = c.get_async(&url).await.unwrap();
                isahc::AsyncReadResponseExt::bytes(&mut resp).await.unwrap()
            }
        });
    });
    group.finish();
}

fn bench_h1_get_text(c: &mut Criterion) {
    let url = h1_small_url();
    let mut group = c.benchmark_group("e2e_h1/get_text");
    group.bench_function("aioduct", |b| {
        b.to_async(&*RT).iter(|| async {
            AIODUCT_H1
                .get(&url)
                .unwrap()
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap()
        });
    });
    group.bench_function("reqwest", |b| {
        b.to_async(&*RT).iter(|| async {
            REQWEST
                .get(&url)
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap()
        });
    });
    group.finish();
}

fn bench_h1_post_4k(c: &mut Criterion) {
    let url = h1_echo_url();
    let payload = Bytes::from(vec![b'x'; 4096]);
    let mut group = c.benchmark_group("e2e_h1/post_4k");
    group.bench_function("aioduct", |b| {
        b.to_async(&*RT).iter(|| {
            let p = payload.clone();
            async {
                AIODUCT_H1
                    .post(&url)
                    .unwrap()
                    .body(p)
                    .send()
                    .await
                    .unwrap()
                    .bytes()
                    .await
                    .unwrap()
            }
        });
    });
    group.bench_function("reqwest", |b| {
        b.to_async(&*RT).iter(|| {
            let p = payload.clone();
            let url = url.clone();
            async move {
                REQWEST
                    .post(&url)
                    .body(p)
                    .send()
                    .await
                    .unwrap()
                    .bytes()
                    .await
                    .unwrap()
            }
        });
    });
    #[cfg(not(target_env = "musl"))]
    group.bench_function("isahc", |b| {
        b.to_async(&*RT).iter(|| {
            let c = ISAHC.clone();
            let url = url.clone();
            let p = payload.clone();
            async move {
                let mut resp = c.post_async(&url, p.to_vec()).await.unwrap();
                isahc::AsyncReadResponseExt::bytes(&mut resp).await.unwrap()
            }
        });
    });
    group.finish();
}

fn bench_h1_download_64k(c: &mut Criterion) {
    let url = h1_64k_url();
    let mut group = c.benchmark_group("e2e_h1/download_64k");
    group.throughput(Throughput::Bytes(BODY_64K as u64));
    group.sample_size(50);
    group.bench_function("aioduct", |b| {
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
    group.bench_function("reqwest", |b| {
        b.to_async(&*RT).iter(|| async {
            REQWEST
                .get(&url)
                .send()
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap()
        });
    });
    group.bench_function("hyper_util", |b| {
        let uri: http::Uri = url.parse().unwrap();
        b.to_async(&*RT).iter(|| {
            let c = HYPER_UTIL_H1.clone();
            let u = uri.clone();
            async move {
                let resp = c.get(u).await.unwrap();
                http_body_util::BodyExt::collect(resp.into_body())
                    .await
                    .unwrap()
                    .to_bytes()
            }
        });
    });
    group.finish();
}

fn bench_h1_download_1m(c: &mut Criterion) {
    let url = h1_1m_url();
    let mut group = c.benchmark_group("e2e_h1/download_1m");
    group.throughput(Throughput::Bytes(BODY_1M as u64));
    group.sample_size(30);
    group.bench_function("aioduct", |b| {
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
    group.bench_function("reqwest", |b| {
        b.to_async(&*RT).iter(|| async {
            REQWEST
                .get(&url)
                .send()
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap()
        });
    });
    group.finish();
}

criterion_group! {
    name = benches;
    config = Criterion::default().measurement_time(Duration::from_secs(5));
    targets =
        bench_h1_get,
        bench_h1_get_text,
        bench_h1_post_4k,
        bench_h1_download_64k,
        bench_h1_download_1m,
}
