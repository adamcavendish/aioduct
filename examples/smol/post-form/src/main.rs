use aioduct_example_support::smol_threads;

use aioduct::SmolClient;
fn main() -> Result<(), aioduct::AioductError> {
    // SAFETY: main has not started any other threads.
    unsafe { smol_threads::configure() };
    smol::block_on(async {
        let client = SmolClient::builder().build().unwrap();

        // POST a URL-encoded form body
        let resp = client
            .post("https://httpbin.org/post")?
            .form(&[("username", "alice"), ("password", "s3cret")])
            .send()
            .await?;

        println!("Status: {}", resp.status());
        println!("Content-Length: {:?}", resp.content_length());

        let body = resp.text().await?;
        println!("\nResponse:\n{body}");

        Ok(())
    })
}
