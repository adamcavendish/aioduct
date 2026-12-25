use std::convert::Infallible;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use criterion::{Criterion, Throughput, criterion_group};
use http::Request;
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt, Full};

use aioduct_bench::{BODY_1M, BODY_64K};

use super::shared::{
    AIODUCT_H2, AIODUCT_H2_KEEP_ALIVE, AIODUCT_H2_TIGHT_WINDOW, HYPER_UTIL_H2, RT, h2c_1m_url,
    h2c_64k_url, h2c_echo_url, h2c_small_url,
};

struct SmallChunksBody {
    remaining: usize,
    chunk: Bytes,
}

impl Body for SmallChunksBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.remaining == 0 {
            return Poll::Ready(None);
        }
        self.remaining -= 1;
        Poll::Ready(Some(Ok(Frame::data(self.chunk.clone()))))
    }

    fn is_end_stream(&self) -> bool {
        self.remaining == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact((self.remaining * self.chunk.len()) as u64)
    }
}

fn bench_h2_get(c: &mut Criterion) {
    let url = h2c_small_url();
    let mut group = c.benchmark_group("e2e_h2/get_small");
    group.bench_function("aioduct", |b| {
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
    group.bench_function("hyper_util", |b| {
        let uri: http::Uri = url.parse().unwrap();
        b.to_async(&*RT).iter(|| {
            let c = HYPER_UTIL_H2.clone();
            let u = uri.clone();
            async move {
                let resp = c.get(u).await.unwrap();
                resp.into_body().collect().await.unwrap().to_bytes()
            }
        });
    });
    group.finish();
}

fn bench_h2_get_keep_alive(c: &mut Criterion) {
    let url = h2c_small_url();
    let mut group = c.benchmark_group("e2e_h2/get_small_keep_alive");
    group.bench_function("aioduct", |b| {
        b.to_async(&*RT).iter(|| async {
            AIODUCT_H2_KEEP_ALIVE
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
    group.finish();
}

fn bench_h2_post_4k(c: &mut Criterion) {
    let url = h2c_echo_url();
    let payload = Bytes::from(vec![b'x'; 4096]);
    let mut group = c.benchmark_group("e2e_h2/post_4k");
    group.bench_function("aioduct", |b| {
        b.to_async(&*RT).iter(|| {
            let p = payload.clone();
            async {
                AIODUCT_H2
                    .post(&url)
                    .unwrap()
                    .body(p)
                    .h2c_prior_knowledge()
                    .send()
                    .await
                    .unwrap()
                    .bytes()
                    .await
                    .unwrap()
            }
        });
    });
    group.bench_function("hyper_util", |b| {
        let uri: http::Uri = url.parse().unwrap();
        b.to_async(&*RT).iter(|| {
            let c = HYPER_UTIL_H2.clone();
            let u = uri.clone();
            let p = payload.clone();
            async move {
                let req = Request::post(u).body(Full::new(p)).unwrap();
                let resp = c.request(req).await.unwrap();
                resp.into_body().collect().await.unwrap().to_bytes()
            }
        });
    });
    group.finish();
}

fn bench_h2_upload_streaming_chunks(c: &mut Criterion) {
    let url = h2c_echo_url();
    let chunk = Bytes::from_static(&[b'u'; 256]);
    let chunk_count = 64usize;
    let total_bytes = (chunk_count * chunk.len()) as u64;
    let mut group = c.benchmark_group("e2e_h2/upload_streaming_64x256b");
    group.throughput(Throughput::Bytes(total_bytes));
    group.sample_size(50);
    group.bench_function("aioduct", |b| {
        b.to_async(&*RT).iter(|| {
            let chunk = chunk.clone();
            async {
                let body = aioduct::body::StreamingBody::new(SmallChunksBody {
                    remaining: chunk_count,
                    chunk,
                });
                AIODUCT_H2
                    .post(&url)
                    .unwrap()
                    .body_stream(body)
                    .h2c_prior_knowledge()
                    .send()
                    .await
                    .unwrap()
                    .bytes()
                    .await
                    .unwrap()
            }
        });
    });
    group.finish();
}

fn bench_h2_download_64k(c: &mut Criterion) {
    let url = h2c_64k_url();
    let mut group = c.benchmark_group("e2e_h2/download_64k");
    group.throughput(Throughput::Bytes(BODY_64K as u64));
    group.sample_size(50);
    group.bench_function("aioduct", |b| {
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
    group.bench_function("hyper_util", |b| {
        let uri: http::Uri = url.parse().unwrap();
        b.to_async(&*RT).iter(|| {
            let c = HYPER_UTIL_H2.clone();
            let u = uri.clone();
            async move {
                let resp = c.get(u).await.unwrap();
                resp.into_body().collect().await.unwrap().to_bytes()
            }
        });
    });
    group.finish();
}

fn bench_h2_download_1m(c: &mut Criterion) {
    let url = h2c_1m_url();
    let mut group = c.benchmark_group("e2e_h2/download_1m");
    group.throughput(Throughput::Bytes(BODY_1M as u64));
    group.sample_size(30);
    group.bench_function("aioduct", |b| {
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
    group.bench_function("hyper_util", |b| {
        let uri: http::Uri = url.parse().unwrap();
        b.to_async(&*RT).iter(|| {
            let c = HYPER_UTIL_H2.clone();
            let u = uri.clone();
            async move {
                let resp = c.get(u).await.unwrap();
                resp.into_body().collect().await.unwrap().to_bytes()
            }
        });
    });
    group.finish();
}

fn bench_h2_multiplex_tight_window(c: &mut Criterion) {
    let url = h2c_64k_url();
    let mut group = c.benchmark_group("e2e_h2/multiplex_tight_window_10x64k");
    group.throughput(Throughput::Bytes((10 * BODY_64K) as u64));
    group.sample_size(30);
    group.bench_function("aioduct", |b| {
        b.to_async(&*RT).iter(|| {
            let client = AIODUCT_H2_TIGHT_WINDOW.clone();
            let url = url.clone();
            async move {
                let futs: Vec<_> = (0..10)
                    .map(|_| {
                        let c = client.clone();
                        let u = url.clone();
                        tokio::spawn(async move {
                            c.get(&u)
                                .unwrap()
                                .h2c_prior_knowledge()
                                .send()
                                .await
                                .unwrap()
                                .bytes()
                                .await
                                .unwrap()
                        })
                    })
                    .collect();
                for f in futs {
                    f.await.unwrap();
                }
            }
        });
    });
    group.finish();
}

criterion_group! {
    name = benches;
    config = Criterion::default().measurement_time(Duration::from_secs(5));
    targets =
        bench_h2_get,
        bench_h2_get_keep_alive,
        bench_h2_post_4k,
        bench_h2_upload_streaming_chunks,
        bench_h2_download_64k,
        bench_h2_download_1m,
        bench_h2_multiplex_tight_window,
}
