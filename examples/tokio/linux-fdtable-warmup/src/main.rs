//! Run `cargo run -p example-tokio-linux-fdtable-warmup -- 256` to request
//! 256 FD slots. Omit the argument to make the same GET with ordinary table growth.

use std::error::Error;

use aioduct::TokioClient;

#[cfg(target_os = "linux")]
fn warm_fd_table(target: &str) -> Result<(), Box<dyn Error>> {
    use std::fs::File;
    use std::num::NonZeroU64;

    use rustix::io::fcntl_dupfd_cloexec;
    use rustix::process::{Resource, getrlimit};

    let slots: NonZeroU64 = target
        .parse()
        .map_err(|_| "expected a positive FD slot count")?;
    let min_fd = i32::try_from(slots.get() - 1).map_err(|_| "target FD exceeds i32::MAX")?;
    if let Some(limit) = getrlimit(Resource::Nofile).current
        && slots.get() > limit
    {
        return Err(format!("{slots} slots exceed the soft RLIMIT_NOFILE of {limit}").into());
    }

    let source = File::open("/dev/null")?;
    let high_fd = fcntl_dupfd_cloexec(&source, min_fd)?;
    // Linux keeps the larger table after both descriptors close.
    drop(high_fd);
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    // In a forking service, run this in each worker after its final fork and
    // before creating any threads that share its descriptor table.
    if let Some(target) = std::env::args().nth(1) {
        #[cfg(target_os = "linux")]
        match warm_fd_table(&target) {
            Ok(()) => println!("Prepared at least {target} FD slots."),
            Err(err) => eprintln!("Skipping FD table warm-up ({err})."),
        }
        #[cfg(not(target_os = "linux"))]
        eprintln!("Skipping the {target}-slot FD table warm-up on this platform.");
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let (addr, _) = aioduct_test_server::h1::h1_server().await;
        let client = TokioClient::builder().build()?;
        let response = client
            .get(&format!("http://{addr}/"))?
            .send()
            .await?
            .error_for_status()?;
        println!(
            "GET / -> {} ({})",
            response.status(),
            response.text().await?
        );
        Ok(())
    })
}
