// features: tokio,json
// runtime: tokio
use std::num::NonZeroUsize;

use aioduct::TokioClient;

#[tokio::main]
async fn main() -> Result<(), aioduct::AioductError> {
    let client = TokioClient::builder().build()?;

    let result = client
        .chunk_download("https://releases.ubuntu.com/24.04/ubuntu-24.04-live-server-amd64.iso")
        .chunks(NonZeroUsize::new(8).unwrap())
        .download()
        .await?;

    println!("Downloaded {} bytes", result.data.len());
    Ok(())
}
