// features: tokio,rustls,rustls-ring,http3
// runtime: tokio
use aioduct::{Http3Mode, TokioClient};

#[tokio::main]
async fn main() -> Result<(), aioduct::AioductError> {
    let client = TokioClient::builder()
        .http3(Http3Mode::AltSvc)
        .build()?;

    // Automatically upgrades to HTTP/3 via Alt-Svc
    let resp = client.get("https://cloudflare.com/")?.send().await?;
    println!("Version: {:?}", resp.version());
    println!("Status: {}", resp.status());
    Ok(())
}
