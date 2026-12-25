mod shared;

mod e2e_concurrent;
mod e2e_features;
mod e2e_h1;
mod e2e_h2;
mod e2e_pooling;
mod e2e_runtime;
mod micro_body;
mod micro_cookie;
mod micro_h2;
mod micro_pool;

criterion::criterion_main!(
    e2e_h1::benches,
    e2e_h2::benches,
    e2e_concurrent::benches,
    e2e_features::benches,
    e2e_pooling::benches,
    e2e_runtime::benches,
    micro_pool::benches,
    micro_cookie::benches,
    micro_body::benches,
    micro_h2::benches,
);
