use aioduct_example_support::smol_threads;

use std::collections::HashMap;
use std::sync::Mutex;

use aioduct::{CacheEntry, CacheStore, HttpCache, Method, SmolClient, Uri};

/// A custom cache store that logs every operation and wraps a simple HashMap.
struct LoggingCacheStore {
    entries: Mutex<HashMap<(Method, Uri), Vec<CacheEntry>>>,
}

impl LoggingCacheStore {
    fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }
}

impl CacheStore for LoggingCacheStore {
    fn get(&self, method: &Method, uri: &Uri) -> Vec<CacheEntry> {
        let entries = self.entries.lock().unwrap();
        let result = entries
            .get(&(method.clone(), uri.clone()))
            .cloned()
            .unwrap_or_default();
        println!("[cache] GET {method} {uri} -> {} variant(s)", result.len());
        result
    }

    fn put(&self, method: &Method, uri: &Uri, entry: CacheEntry) {
        println!("[cache] PUT {method} {uri}");
        self.entries
            .lock()
            .unwrap()
            .entry((method.clone(), uri.clone()))
            .or_default()
            .push(entry);
    }

    fn remove(&self, method: &Method, uri: &Uri) {
        println!("[cache] REMOVE {method} {uri}");
        self.entries
            .lock()
            .unwrap()
            .remove(&(method.clone(), uri.clone()));
    }

    fn clear(&self) {
        println!("[cache] CLEAR");
        self.entries.lock().unwrap().clear();
    }

    fn len(&self) -> usize {
        self.entries.lock().unwrap().values().map(|v| v.len()).sum()
    }
}

fn main() -> Result<(), aioduct::AioductError> {
    // SAFETY: main has not started any other threads.
    unsafe { smol_threads::configure() };
    smol::block_on(async {
        let store = LoggingCacheStore::new();
        let cache = HttpCache::builder().store(store).build_for_runtime();
        let client = SmolClient::builder().cache(cache).build().unwrap();

        // First request — hits the server, stores in the custom cache
        let resp = client.get("https://httpbin.org/cache/60")?.send().await?;
        println!("First request: {}", resp.status());
        let body1 = resp.text().await?;

        // Second request — served from the custom cache (no network round-trip)
        let resp = client.get("https://httpbin.org/cache/60")?.send().await?;
        println!("Second request: {}", resp.status());
        let body2 = resp.text().await?;

        assert_eq!(body1, body2);
        println!("Cache hit confirmed — bodies match");

        Ok(())
    })
}
