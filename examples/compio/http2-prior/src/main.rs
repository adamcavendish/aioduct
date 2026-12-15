use aioduct::CompioClient;
fn main() -> Result<(), aioduct::AioductError> {
    compio_runtime::Runtime::new().unwrap().block_on(async {
        let client = CompioClient::builder().build().unwrap();
        let _resp = client
            .get("http://localhost:8080/")?
            .h2c_prior_knowledge()
            .send()
            .await?;
        Ok(())
    })
}
