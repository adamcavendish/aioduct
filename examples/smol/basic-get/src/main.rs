use aioduct_example_support::smol_threads;

use aioduct::SmolClient;

fn main() -> Result<(), aioduct::AioductError> {
    // SAFETY: main has not started any other threads.
    unsafe { smol_threads::configure() };
    smol::block_on(async {
        let client = SmolClient::builder().build().unwrap();

        // Simple GET request
        let resp = client.get("https://httpbin.org/get")?.send().await?;

        println!("Status: {}", resp.status());
        println!("URL: {}", resp.url());
        println!("Version: {:?}", resp.version());

        // Read response headers
        for (name, value) in resp.headers() {
            println!("  {name}: {}", value.to_str().unwrap_or("<binary>"));
        }

        // Read body as text
        let body = resp.text().await?;
        println!("\nBody:\n{body}");

        Ok(())
    })
}
