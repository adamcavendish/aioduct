// features: tokio,json
// runtime: tokio
use aioduct::{TokioClient, HttpCache, InMemoryCacheStore};

#[tokio::main]
async fn main() -> Result<(), aioduct::AioductError> {
    let cache = HttpCache::builder()
        .store(InMemoryCacheStore::new(256))
        .build_for_runtime();

    let client = TokioClient::builder()
        .cache(cache)
        .build()?;

    // First request: fetches from server, caches response
    let r1 = client.get("https://httpbin.org/cache/60")?.send().await?;
    println!("Request 1: {} (from network)", r1.status());

    // Second request: served from cache (no network)
    let r2 = client.get("https://httpbin.org/cache/60")?.send().await?;
    println!("Request 2: {} (from cache)", r2.status());
    Ok(())
}
