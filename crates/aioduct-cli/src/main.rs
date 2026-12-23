use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    aioduct_cli::run_cli().await
}
