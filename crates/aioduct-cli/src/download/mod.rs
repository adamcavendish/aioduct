#[cfg(feature = "cli")]
mod checksum;
pub(crate) mod checksum_spec;
#[cfg(feature = "cli")]
mod cli;
#[cfg(feature = "cli")]
mod control_file;
pub(crate) mod control_file_format;
#[cfg(feature = "cli")]
mod disk_writer;
#[cfg(feature = "cli")]
mod endgame;
#[cfg(feature = "cli")]
mod engine;
#[cfg(feature = "cli")]
mod file_entry;
pub(crate) mod filename;
#[cfg(feature = "cli")]
mod multi_file_tui;
pub(crate) mod piece;
#[cfg(feature = "cli")]
mod piece_grid;
#[cfg(feature = "cli")]
mod progress;
#[cfg(feature = "cli")]
mod request_config;
#[cfg(feature = "cli")]
mod scheduler;
#[cfg(feature = "cli")]
mod segment_man;
#[cfg(feature = "cli")]
mod speed_monitor;
#[cfg(feature = "cli")]
mod tui_common;
#[cfg(feature = "cli")]
mod tui_state;
#[cfg(feature = "cli")]
mod webdav;
pub(crate) mod webdav_xml;
#[cfg(feature = "cli")]
mod worker;

#[cfg(feature = "cli")]
pub use cli::DownloadArgs;

#[cfg(feature = "cli")]
mod runtime {
    use std::process::ExitCode;
    use std::sync::Arc;

    use super::cli::Cli;
    use super::engine::DownloadEngine;
    use super::progress::{self, ProgressTracker};
    use super::{checksum, control_file, request_config, webdav};

    #[derive(Debug, thiserror::Error)]
    pub(crate) enum DownloadError {
        #[error(transparent)]
        Http(#[from] aioduct::AioductError),
        #[error(transparent)]
        Io(#[from] std::io::Error),
        #[error("server did not report content length")]
        MissingContentLength,
        #[error("output file validation failed: {0}")]
        OutputValidation(String),
        #[error("download worker task failed: {0}")]
        WorkerJoin(#[from] tokio::task::JoinError),
        #[error("download incomplete")]
        Incomplete,
        #[error("cancelled")]
        Cancelled,
        #[error("invalid range request: {0}")]
        InvalidRange(String),
        #[error("range request returned {0}; expected 206 Partial Content")]
        UnexpectedStatus(http::StatusCode),
        #[error("stall detected: {bps:.0} B/s over {secs:.0}s")]
        StallDetected { bps: f64, secs: f64 },
        #[error("read timeout: no data received for 30s")]
        ReadTimeout,
        #[error("range response ended early: expected {expected} bytes, got {actual}")]
        TruncatedRange { expected: u64, actual: usize },
        #[error("{0}")]
        InvalidContentRange(String),
    }

    struct ExpandedUri {
        url: String,
        known_size: Option<u64>,
        relative_path: Option<String>,
    }

    pub async fn run(args: super::DownloadArgs) -> ExitCode {
        let cli = args;

        init_logging(&cli);

        let uris = match cli.all_uris() {
            Ok(uris) => uris,
            Err(e) => {
                eprintln!("Error reading input file: {e}");
                return ExitCode::from(28);
            }
        };

        if uris.is_empty() {
            eprintln!("No URIs specified. Use --help for usage.");
            return ExitCode::from(28);
        }

        if cli.out.is_some() && uris.len() > 1 {
            eprintln!("Error: -o/--out can only be used with a single URI");
            return ExitCode::from(28);
        }

        if let Err(e) = tokio::fs::create_dir_all(&cli.dir).await {
            eprintln!("Error creating output directory: {e}");
            return ExitCode::from(15);
        }

        let checksum = match cli.checksum.as_deref().map(checksum::parse).transpose() {
            Ok(checksum) => checksum,
            Err(e) => {
                eprintln!("Error: {e}");
                return ExitCode::from(28);
            }
        };

        let cli = Arc::new(cli);
        let engine = DownloadEngine::new(Arc::clone(&cli), checksum);

        // WebDAV recursive expansion
        let uris: Vec<ExpandedUri> = if cli.recursive {
            expand_webdav_uris(&engine, &cli, &uris).await
        } else {
            uris.into_iter()
                .map(|url| ExpandedUri {
                    url,
                    known_size: None,
                    relative_path: None,
                })
                .collect()
        };

        if uris.is_empty() {
            eprintln!("No downloadable files found.");
            return ExitCode::from(28);
        }

        let tracker = ProgressTracker::new(cli.quiet, cli.plain);

        if cli.dry_run {
            return dry_run(&engine, &uris).await;
        }

        download_multi_mode(&engine, &cli, &tracker, &uris).await
    }

    async fn dry_run(engine: &DownloadEngine, uris: &[ExpandedUri]) -> ExitCode {
        for eu in uris {
            match engine
                .probe(&eu.url, eu.known_size, eu.relative_path.as_deref())
                .await
            {
                Ok(task) => {
                    let size = task
                        .total_size
                        .map(progress::format_size)
                        .unwrap_or_else(|| "unknown".to_string());
                    println!(
                        "{}\n  Output: {}\n  Size: {}\n  Range: {}\n",
                        eu.url,
                        task.output.display(),
                        size,
                        if task.supports_range { "yes" } else { "no" },
                    );
                }
                Err(e) => {
                    eprintln!("{}\n  Error: {e}\n", eu.url);
                }
            }
        }
        ExitCode::SUCCESS
    }

    async fn download_multi_mode(
        engine: &DownloadEngine,
        cli: &Cli,
        tracker: &ProgressTracker,
        uris: &[ExpandedUri],
    ) -> ExitCode {
        let mut tasks = Vec::new();
        let mut skipped = 0usize;
        for eu in uris {
            match engine
                .probe(&eu.url, eu.known_size, eu.relative_path.as_deref())
                .await
            {
                Ok(task) => {
                    if task.output.exists()
                        && !control_file::ControlFile::control_path(&task.output).exists()
                    {
                        if engine.has_checksum() {
                            let existing = engine.verify_existing_output(&task.output).await;
                            if existing.error.is_none() {
                                if !cli.quiet {
                                    eprintln!(
                                        "[SKIP] {} (already complete, checksum verified)",
                                        task.output.display()
                                    );
                                }
                                skipped += 1;
                                continue;
                            }
                            if !cli.quiet {
                                let reason = existing
                                    .error
                                    .as_deref()
                                    .unwrap_or("checksum verification failed");
                                eprintln!(
                                    "[INFO] {} exists but failed checksum ({reason}); redownloading",
                                    task.output.display()
                                );
                            }
                        } else {
                            if !cli.quiet {
                                eprintln!("[SKIP] {} (already complete)", task.output.display());
                            }
                            skipped += 1;
                            continue;
                        }
                    }
                    if !cli.quiet {
                        let size_str = task
                            .total_size
                            .map(progress::format_size)
                            .unwrap_or_else(|| "unknown".to_string());
                        let range_str = if task.supports_range { "yes" } else { "no" };
                        eprintln!(
                            "[INFO] {} | size: {} | range: {}",
                            task.output.display(),
                            size_str,
                            range_str,
                        );
                    }
                    tasks.push(task);
                }
                Err(e) => {
                    if !cli.quiet {
                        eprintln!("[ERROR] {}: {e}", eu.url);
                    }
                }
            }
        }

        if engine.has_checksum() && tasks.len() > 1 {
            if !cli.quiet {
                eprintln!("Error: --checksum supports one downloadable output at a time");
            }
            return ExitCode::from(28);
        }

        if tasks.is_empty() {
            if skipped > 0 {
                if !cli.quiet {
                    eprintln!(
                        "[INFO] All {} files already downloaded, nothing to do.",
                        skipped
                    );
                }
                return ExitCode::SUCCESS;
            }
            return ExitCode::from(28);
        }

        let results = engine.download_multi(tasks).await;
        tracker.print_summary(&results);

        let has_errors = results.iter().any(|r| r.error.is_some());
        if has_errors {
            ExitCode::from(1)
        } else {
            ExitCode::SUCCESS
        }
    }

    async fn expand_webdav_uris(
        engine: &DownloadEngine,
        cli: &Cli,
        uris: &[String],
    ) -> Vec<ExpandedUri> {
        let extra = request_config::ExtraRequestConfig::from_cli(cli);
        let max_depth = if cli.max_depth == 0 {
            None
        } else {
            Some(cli.max_depth)
        };

        let mut expanded = Vec::new();
        for uri in uris {
            if uri.ends_with('/') {
                if !cli.quiet {
                    eprintln!("[INFO] Enumerating WebDAV directory: {uri}");
                }
                match webdav::enumerate(engine.client(), uri, &extra, max_depth).await {
                    Ok(files) => {
                        if !cli.quiet {
                            eprintln!("[INFO] Found {} files in {uri}", files.len());
                        }
                        for f in files {
                            expanded.push(ExpandedUri {
                                url: f.url,
                                known_size: f.size,
                                relative_path: Some(f.relative_path),
                            });
                        }
                    }
                    Err(e) => {
                        eprintln!("[ERROR] WebDAV enumeration failed for {uri}: {e}");
                        expanded.push(ExpandedUri {
                            url: uri.clone(),
                            known_size: None,
                            relative_path: None,
                        });
                    }
                }
            } else {
                expanded.push(ExpandedUri {
                    url: uri.clone(),
                    known_size: None,
                    relative_path: None,
                });
            }
        }
        expanded
    }

    fn init_logging(cli: &Cli) {
        use tracing_subscriber::EnvFilter;

        let level = if cli.log.is_some() && cli.log_level == "warn" {
            "debug"
        } else {
            &cli.log_level
        };
        let filter = EnvFilter::try_new(level).unwrap_or_else(|_| EnvFilter::new("warn"));

        let builder = tracing_subscriber::fmt().with_env_filter(filter);

        match &cli.log {
            Some(path) if path.display().to_string() == "-" => {
                builder.with_writer(std::io::stdout).init();
            }
            Some(path) => {
                let file = std::fs::File::create(path).expect("failed to create log file");
                builder
                    .with_writer(std::sync::Mutex::new(file))
                    .with_ansi(false)
                    .init();
            }
            None => {
                builder.with_writer(std::io::stderr).init();
            }
        }
    }
}

#[cfg(feature = "cli")]
use runtime::DownloadError;
#[cfg(feature = "cli")]
pub use runtime::run;
