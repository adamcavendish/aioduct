use aioduct::CompioClient;
fn main() -> Result<(), aioduct::AioductError> {
    compio_runtime::Runtime::new().unwrap().block_on(async {
        let client = CompioClient::builder().build_local().unwrap();

        // POST a URL-encoded form body
        let resp = client
            .post_local("https://httpbin.org/post")?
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
