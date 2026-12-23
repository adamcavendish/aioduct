#![cfg_attr(feature = "cli", allow(dead_code))]

#[cfg(feature = "cli")]
mod common;
#[cfg(any(feature = "cli", feature = "__fuzz"))]
mod download;
#[cfg(feature = "cli")]
mod http;
#[cfg(feature = "cli")]
mod util;

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub mod __fuzz;

#[cfg(feature = "cli")]
mod cli_app {
    use std::process::ExitCode;

    use clap::{CommandFactory, Parser, Subcommand};

    use crate::{download, http};

    #[derive(Parser)]
    #[command(
        name = "aioduct",
        about = "Unified HTTP toolkit — parallel downloads and HTTP requests",
        version
    )]
    struct Cli {
        #[command(subcommand)]
        command: Option<Command>,
    }

    #[derive(Subcommand)]
    enum Command {
        /// Parallel segmented download
        Download(download::DownloadArgs),
        /// HTTP request tool (curl-style)
        Http(http::HttpArgs),
        /// Print version information
        Version,
    }

    pub async fn run_cli() -> ExitCode {
        let cli = Cli::parse();
        match cli.command {
            Some(Command::Download(args)) => download::run(args).await,
            Some(Command::Http(args)) => http::run(args).await,
            Some(Command::Version) => {
                print_version();
                ExitCode::SUCCESS
            }
            None => {
                Cli::command().print_help().ok();
                println!();
                ExitCode::from(2)
            }
        }
    }

    fn print_version() {
        println!("aioduct {}", env!("CARGO_PKG_VERSION"));
    }
}

#[cfg(feature = "cli")]
pub use cli_app::run_cli;
