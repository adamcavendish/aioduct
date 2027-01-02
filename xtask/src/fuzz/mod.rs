mod coverage;
mod issue;
mod layout;
mod report;
mod visibility;
mod workflow_paths;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use report::{
    FuzzTargetReport, ShardReport, extract_error_excerpt, load_shard_reports,
    parse_libfuzzer_stats, render_issue_markdown, render_summary_markdown,
};

pub(crate) const DEFAULT_FUZZ_DIR: &str = "fuzz";
const DEFAULT_TIMEOUT_SECS: u64 = 10;
const DEFAULT_RSS_LIMIT_MB: u64 = 2048;
const DEFAULT_MAX_CORPUS_BYTES: u64 = 8 * 1024 * 1024;
const DEFAULT_CONCURRENCY: usize = 4;
const DEFAULT_TMIN_RUNS: u64 = 255;
const DEFAULT_TMIN_MAX_TIME_SECS: u64 = 60;
const MAX_TMIN_ARTIFACTS_PER_TARGET: usize = 3;

pub(crate) fn run(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let Some(subcommand) = args.next() else {
        print_help();
        return Err(
            "missing fuzz subcommand (`list`, `check`, `check-layout`, `explore`, `run-shard`, `summarize`, `publish-issue`, or `coverage`)"
                .to_owned(),
        );
    };

    match subcommand.as_str() {
        "-h" | "--help" | "help" => {
            print_help();
            Ok(())
        }
        "list" => run_list(args),
        "check" => run_check(args),
        "check-layout" => {
            let cli = layout::parse_check_layout_args(args)?;
            if cli.show_help {
                print_help();
                return Ok(());
            }
            layout::run_check_layout(cli)
        }
        "explore" => run_explore(args),
        "run-shard" => run_shard(args),
        "summarize" => run_summarize(args),
        "publish-issue" => {
            let cli = issue::parse_publish_issue_args(args)?;
            if cli.show_help {
                print_help();
                return Ok(());
            }
            issue::run_publish_issue(cli)
        }
        "coverage" => {
            let cli = coverage::parse_coverage_args(args)?;
            if cli.show_help {
                print_help();
                return Ok(());
            }
            coverage::run_coverage(cli)
        }
        other => Err(format!(
            "unknown fuzz subcommand `{other}` (expected `list`, `check`, `check-layout`, `explore`, `run-shard`, `summarize`, `publish-issue`, or `coverage`)"
        )),
    }
}

fn print_help() {
    eprintln!(
        "\
Usage:
  cargo xtask fuzz list [--fuzz-dir <PATH>]
  cargo xtask fuzz check (--target <NAME> | --all) [--dev] [--fuzz-dir <PATH>]
  cargo xtask fuzz check-layout [--fuzz-dir <PATH>] [--print-budget]
  cargo xtask fuzz explore --target <NAME> --max-total-time <SECS>
                           [--corpus-dir <PATH>] [--timeout <SECS>]
                           [--rss-limit-mb <MB>] [--max-corpus-bytes <BYTES>]
                           [--fuzz-dir <PATH>]
  cargo xtask fuzz run-shard --shard-index <I> --shard-total <N>
                             --max-total-time <SECS> [--targets <CSV>]
                             [--concurrency <K>] [--corpus-root <PATH>]
                             [--timeout <SECS>] [--rss-limit-mb <MB>]
                             [--max-corpus-bytes <BYTES>]
                             [--report-json <PATH>] [--summary-md <PATH>]
                             [--fuzz-dir <PATH>]
  cargo xtask fuzz summarize --reports-dir <DIR> [--run-url <URL>]
                             [--summary-md <PATH>] [--issue-body <PATH>]
  cargo xtask fuzz publish-issue --repo <OWNER/REPO> --body-file <PATH>
                                 [--title <TITLE>] [--label <LABEL>]
  cargo xtask fuzz coverage [--targets <CSV>] [--corpus-root <PATH>]...
                            [--concurrency <K>] [--output-dir <PATH>]
                            [--summary-md <PATH>] [--history-json <PATH>]
                            [--commit-sha <SHA>] [--commit-message <MSG>]
                            [--run-url <URL>] [--timestamp-ms <MS>]
                            [--fuzz-dir <PATH>]

Manage standalone nightly cargo-fuzz targets without inline shell glue:
  list           Discover and verify all fuzz targets, committed seeds, and dictionaries
  check          Build target(s) and replay committed seeds (`-runs=0`, validating dicts)
  check-layout   Enforce fuzz harness placement boundaries and ratchet line budgets
  explore        Run bounded exploration with guardrails and optional persistent corpus
  run-shard      Build, replay, explore, minimize crashes (`tmin`), and merge corpora
  summarize      Aggregate shard JSON reports into Markdown summary and failure issue body
  publish-issue  Create or comment on a deduplicated GitHub issue via `gh` CLI
  coverage       Generate merged LLVM source-based HTML and Markdown fuzz coverage"
    );
}

#[derive(Debug, Clone)]
struct ListArgs {
    fuzz_dir: PathBuf,
    show_help: bool,
}

#[derive(Debug, Clone)]
struct CheckArgs {
    target: Option<String>,
    all: bool,
    dev: bool,
    fuzz_dir: PathBuf,
    show_help: bool,
}

#[derive(Debug, Clone)]
struct ExploreArgs {
    target: String,
    fuzz_dir: PathBuf,
    max_total_time: u64,
    corpus_dir: Option<PathBuf>,
    timeout_secs: u64,
    rss_limit_mb: u64,
    max_corpus_bytes: u64,
    show_help: bool,
}

#[derive(Debug, Clone)]
struct RunShardArgs {
    shard_index: usize,
    shard_total: usize,
    max_total_time: u64,
    targets_override: Option<Vec<String>>,
    concurrency: usize,
    corpus_root: Option<PathBuf>,
    timeout_secs: u64,
    rss_limit_mb: u64,
    max_corpus_bytes: u64,
    report_json: Option<PathBuf>,
    summary_md: Option<PathBuf>,
    fuzz_dir: PathBuf,
    show_help: bool,
}

#[derive(Debug, Clone)]
struct SummarizeArgs {
    reports_dir: PathBuf,
    run_url: Option<String>,
    summary_md: Option<PathBuf>,
    issue_body: Option<PathBuf>,
    show_help: bool,
}

fn parse_list_args(mut args: impl Iterator<Item = String>) -> Result<ListArgs, String> {
    let mut fuzz_dir = PathBuf::from(DEFAULT_FUZZ_DIR);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                return Ok(ListArgs {
                    fuzz_dir,
                    show_help: true,
                });
            }
            "--fuzz-dir" => fuzz_dir = PathBuf::from(next_non_empty(&mut args, &arg)?),
            other => {
                return Err(format!(
                    "unknown argument `{other}` for `fuzz list` (run `--help` for usage)"
                ));
            }
        }
    }
    Ok(ListArgs {
        fuzz_dir,
        show_help: false,
    })
}

fn parse_check_args(mut args: impl Iterator<Item = String>) -> Result<CheckArgs, String> {
    let mut target = None;
    let mut all = false;
    let mut dev = false;
    let mut fuzz_dir = PathBuf::from(DEFAULT_FUZZ_DIR);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                return Ok(CheckArgs {
                    target: None,
                    all: false,
                    dev: false,
                    fuzz_dir,
                    show_help: true,
                });
            }
            "--target" => target = Some(next_non_empty(&mut args, &arg)?),
            "--all" => all = true,
            "--dev" => dev = true,
            "--fuzz-dir" => fuzz_dir = PathBuf::from(next_non_empty(&mut args, &arg)?),
            other => {
                return Err(format!(
                    "unknown argument `{other}` for `fuzz check` (run `--help` for usage)"
                ));
            }
        }
    }

    if all && target.is_some() {
        return Err("`--all` and `--target` are mutually exclusive".to_owned());
    }
    if !all && target.is_none() {
        return Err("missing required `--target <NAME>` or `--all` argument".to_owned());
    }
    if let Some(ref name) = target {
        validate_target_name(name)?;
    }

    Ok(CheckArgs {
        target,
        all,
        dev,
        fuzz_dir,
        show_help: false,
    })
}

fn parse_explore_args(mut args: impl Iterator<Item = String>) -> Result<ExploreArgs, String> {
    let mut target = None;
    let mut fuzz_dir = PathBuf::from(DEFAULT_FUZZ_DIR);
    let mut max_total_time = None;
    let mut corpus_dir = None;
    let mut timeout_secs = DEFAULT_TIMEOUT_SECS;
    let mut rss_limit_mb = DEFAULT_RSS_LIMIT_MB;
    let mut max_corpus_bytes = DEFAULT_MAX_CORPUS_BYTES;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                return Ok(ExploreArgs {
                    target: String::new(),
                    fuzz_dir,
                    max_total_time: 0,
                    corpus_dir: None,
                    timeout_secs,
                    rss_limit_mb,
                    max_corpus_bytes,
                    show_help: true,
                });
            }
            "--target" => target = Some(next_non_empty(&mut args, &arg)?),
            "--fuzz-dir" => fuzz_dir = PathBuf::from(next_non_empty(&mut args, &arg)?),
            "--corpus-dir" => corpus_dir = Some(PathBuf::from(next_non_empty(&mut args, &arg)?)),
            "--max-total-time" => {
                max_total_time = Some(parse_positive_u64(&mut args, &arg)?);
            }
            "--timeout" => {
                timeout_secs = parse_positive_u64(&mut args, &arg)?;
            }
            "--rss-limit-mb" => {
                rss_limit_mb = parse_positive_u64(&mut args, &arg)?;
            }
            "--max-corpus-bytes" => {
                max_corpus_bytes = parse_positive_u64(&mut args, &arg)?;
            }
            other => {
                return Err(format!(
                    "unknown argument `{other}` for `fuzz explore` (run `--help` for usage)"
                ));
            }
        }
    }

    let Some(target) = target else {
        return Err("missing required `--target <NAME>` argument".to_owned());
    };
    validate_target_name(&target)?;

    let Some(max_total_time) = max_total_time else {
        return Err("missing required `--max-total-time <SECS>` argument".to_owned());
    };

    Ok(ExploreArgs {
        target,
        fuzz_dir,
        max_total_time,
        corpus_dir,
        timeout_secs,
        rss_limit_mb,
        max_corpus_bytes,
        show_help: false,
    })
}

fn parse_run_shard_args(mut args: impl Iterator<Item = String>) -> Result<RunShardArgs, String> {
    let mut shard_index = None;
    let mut shard_total = None;
    let mut max_total_time = None;
    let mut targets_override = None;
    let mut concurrency = DEFAULT_CONCURRENCY;
    let mut corpus_root = None;
    let mut timeout_secs = DEFAULT_TIMEOUT_SECS;
    let mut rss_limit_mb = DEFAULT_RSS_LIMIT_MB;
    let mut max_corpus_bytes = DEFAULT_MAX_CORPUS_BYTES;
    let mut report_json = None;
    let mut summary_md = None;
    let mut fuzz_dir = PathBuf::from(DEFAULT_FUZZ_DIR);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                return Ok(RunShardArgs {
                    shard_index: 0,
                    shard_total: 1,
                    max_total_time: 1,
                    targets_override: None,
                    concurrency,
                    corpus_root: None,
                    timeout_secs,
                    rss_limit_mb,
                    max_corpus_bytes,
                    report_json: None,
                    summary_md: None,
                    fuzz_dir,
                    show_help: true,
                });
            }
            "--shard-index" => {
                let raw = next_non_empty(&mut args, &arg)?;
                shard_index = Some(raw.parse::<usize>().map_err(|_| {
                    format!("invalid `--shard-index` value `{raw}`: expected non-negative integer")
                })?);
            }
            "--shard-total" => {
                let raw = next_non_empty(&mut args, &arg)?;
                let val = raw.parse::<usize>().map_err(|_| {
                    format!("invalid `--shard-total` value `{raw}`: expected positive integer")
                })?;
                if val == 0 {
                    return Err("`--shard-total` must be greater than zero".to_owned());
                }
                shard_total = Some(val);
            }
            "--max-total-time" => {
                max_total_time = Some(parse_positive_u64(&mut args, &arg)?);
            }
            "--targets" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "flag `--targets` requires a value".to_owned())?;
                let parsed: Vec<String> = raw
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
                for name in &parsed {
                    validate_target_name(name)?;
                }
                if !parsed.is_empty() {
                    targets_override = Some(parsed);
                }
            }
            "--concurrency" => {
                let raw = next_non_empty(&mut args, &arg)?;
                let val = raw.parse::<usize>().map_err(|_| {
                    format!("invalid `--concurrency` value `{raw}`: expected positive integer")
                })?;
                if val == 0 {
                    return Err("`--concurrency` must be greater than zero".to_owned());
                }
                concurrency = val;
            }
            "--corpus-root" => {
                corpus_root = Some(PathBuf::from(next_non_empty(&mut args, &arg)?));
            }
            "--timeout" => {
                timeout_secs = parse_positive_u64(&mut args, &arg)?;
            }
            "--rss-limit-mb" => {
                rss_limit_mb = parse_positive_u64(&mut args, &arg)?;
            }
            "--max-corpus-bytes" => {
                max_corpus_bytes = parse_positive_u64(&mut args, &arg)?;
            }
            "--report-json" => {
                report_json = Some(PathBuf::from(next_non_empty(&mut args, &arg)?));
            }
            "--summary-md" => {
                summary_md = Some(PathBuf::from(next_non_empty(&mut args, &arg)?));
            }
            "--fuzz-dir" => fuzz_dir = PathBuf::from(next_non_empty(&mut args, &arg)?),
            other => {
                return Err(format!(
                    "unknown argument `{other}` for `fuzz run-shard` (run `--help` for usage)"
                ));
            }
        }
    }

    let shard_index =
        shard_index.ok_or_else(|| "missing required `--shard-index <I>` argument".to_owned())?;
    let shard_total =
        shard_total.ok_or_else(|| "missing required `--shard-total <N>` argument".to_owned())?;
    if shard_index >= shard_total {
        return Err(format!(
            "`--shard-index` ({shard_index}) must be less than `--shard-total` ({shard_total})"
        ));
    }
    let max_total_time = max_total_time
        .ok_or_else(|| "missing required `--max-total-time <SECS>` argument".to_owned())?;

    Ok(RunShardArgs {
        shard_index,
        shard_total,
        max_total_time,
        targets_override,
        concurrency,
        corpus_root,
        timeout_secs,
        rss_limit_mb,
        max_corpus_bytes,
        report_json,
        summary_md,
        fuzz_dir,
        show_help: false,
    })
}

fn parse_summarize_args(mut args: impl Iterator<Item = String>) -> Result<SummarizeArgs, String> {
    let mut reports_dir = None;
    let mut run_url = None;
    let mut summary_md = None;
    let mut issue_body = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                return Ok(SummarizeArgs {
                    reports_dir: PathBuf::new(),
                    run_url: None,
                    summary_md: None,
                    issue_body: None,
                    show_help: true,
                });
            }
            "--reports-dir" => reports_dir = Some(PathBuf::from(next_non_empty(&mut args, &arg)?)),
            "--run-url" => run_url = Some(next_non_empty(&mut args, &arg)?),
            "--summary-md" => summary_md = Some(PathBuf::from(next_non_empty(&mut args, &arg)?)),
            "--issue-body" => issue_body = Some(PathBuf::from(next_non_empty(&mut args, &arg)?)),
            other => {
                return Err(format!(
                    "unknown argument `{other}` for `fuzz summarize` (run `--help` for usage)"
                ));
            }
        }
    }

    let reports_dir =
        reports_dir.ok_or_else(|| "missing required `--reports-dir <DIR>` argument".to_owned())?;

    Ok(SummarizeArgs {
        reports_dir,
        run_url,
        summary_md,
        issue_body,
        show_help: false,
    })
}

pub(crate) fn next_non_empty(
    args: &mut impl Iterator<Item = String>,
    flag: &str,
) -> Result<String, String> {
    args.next()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("flag `{flag}` requires a non-empty value"))
}

fn parse_positive_u64(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<u64, String> {
    let raw = next_non_empty(args, flag)?;
    let value = raw
        .parse::<u64>()
        .map_err(|_| format!("invalid `{flag}` value `{raw}`: expected a positive integer"))?;
    if value == 0 {
        return Err(format!("`{flag}` must be greater than zero"));
    }
    Ok(value)
}

pub(crate) fn validate_target_name(target: &str) -> Result<(), String> {
    let valid = !target.is_empty()
        && target
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-');
    if valid {
        Ok(())
    } else {
        Err(format!("invalid fuzz target name `{target}`"))
    }
}

fn run_list(args: impl Iterator<Item = String>) -> Result<(), String> {
    let cli = parse_list_args(args)?;
    if cli.show_help {
        print_help();
        return Ok(());
    }

    let targets = discover_targets(&cli.fuzz_dir)?;
    workflow_paths::verify_fuzz_workflow_paths(&cli.fuzz_dir)?;
    for target in targets {
        println!("{target}");
    }
    Ok(())
}

fn run_check(args: impl Iterator<Item = String>) -> Result<(), String> {
    let cli = parse_check_args(args)?;
    if cli.show_help {
        print_help();
        return Ok(());
    }

    let build_prefix: &[&str] = if cli.dev {
        &["build", "--dev", "--fuzz-dir"]
    } else {
        &["build", "--fuzz-dir"]
    };

    if cli.all {
        let targets = discover_targets(&cli.fuzz_dir)?;
        let listed = fetch_cargo_fuzz_listed_targets(&cli.fuzz_dir)?;
        for target in &targets {
            if !listed.contains(target.as_str()) {
                return Err(format!(
                    "fuzz target `{target}` is not listed by `cargo +nightly fuzz list`"
                ));
            }
        }

        // Build every fuzz target in a single Cargo invocation.
        run_cargo_fuzz_status(&cli.fuzz_dir, build_prefix, &[])?;

        for target in &targets {
            let seeds_dir = verify_target_and_seeds(&cli.fuzz_dir, target)?;
            replay_seeds(&cli.fuzz_dir, target, &seeds_dir, cli.dev)?;
        }
        return Ok(());
    }

    let target = cli
        .target
        .as_deref()
        .ok_or_else(|| "missing `--target`".to_owned())?;
    let seeds_dir = verify_target_and_seeds(&cli.fuzz_dir, target)?;
    verify_listed_by_cargo_fuzz(&cli.fuzz_dir, target)?;

    run_cargo_fuzz_status(&cli.fuzz_dir, build_prefix, &[target])?;
    replay_seeds(&cli.fuzz_dir, target, &seeds_dir, cli.dev)
}

fn run_explore(args: impl Iterator<Item = String>) -> Result<(), String> {
    let cli = parse_explore_args(args)?;
    if cli.show_help {
        print_help();
        return Ok(());
    }

    let seeds_dir = verify_target_and_seeds(&cli.fuzz_dir, &cli.target)?;
    verify_listed_by_cargo_fuzz(&cli.fuzz_dir, &cli.target)?;

    let temp_corpus = TempDirGuard::create(&cli.target)?;
    copy_seed_files(&seeds_dir, temp_corpus.path())?;
    if let Some(ref persistent_dir) = cli.corpus_dir
        && persistent_dir.is_dir()
    {
        copy_corpus_files(persistent_dir, temp_corpus.path())?;
    }

    let dict = require_dictionary(&cli.fuzz_dir, &cli.target)?;
    validate_dictionary_file(&dict)?;
    let fuzz_flags = build_explore_libfuzzer_flags(
        cli.max_total_time,
        cli.timeout_secs,
        cli.rss_limit_mb,
        Some(dict.as_path()),
    )?;

    let corpus_arg = path_to_str(temp_corpus.path())?;
    let mut suffix = vec![cli.target.as_str(), corpus_arg, "--"];
    suffix.extend(fuzz_flags.iter().map(String::as_str));

    let run_result = run_cargo_fuzz_status(&cli.fuzz_dir, &["run", "--fuzz-dir"], &suffix);

    if let Some(ref persistent_dir) = cli.corpus_dir {
        let _ = minimize_corpus(
            &cli.fuzz_dir,
            &cli.target,
            temp_corpus.path(),
            persistent_dir,
            cli.timeout_secs,
            cli.rss_limit_mb,
            cli.max_corpus_bytes,
            Some(dict.as_path()),
        );
    }

    run_result
}

fn run_shard(args: impl Iterator<Item = String>) -> Result<(), String> {
    let cli = parse_run_shard_args(args)?;
    if cli.show_help {
        print_help();
        return Ok(());
    }

    let all_targets = discover_targets(&cli.fuzz_dir)?;
    let selected = if let Some(ref requested) = cli.targets_override {
        for target in requested {
            if !all_targets.iter().any(|known| known == target) {
                return Err(format!(
                    "requested fuzz target `{target}` is not registered in `{}/Cargo.toml`",
                    cli.fuzz_dir.display()
                ));
            }
        }
        select_shard_targets(requested, cli.shard_index, cli.shard_total)?
    } else {
        select_shard_targets(&all_targets, cli.shard_index, cli.shard_total)?
    };

    if cli.targets_override.is_none()
        && let Some(ref corpus_root) = cli.corpus_root
        && corpus_root.is_dir()
    {
        match prune_stale_shard_corpora(corpus_root, &selected) {
            Ok(0) => {}
            Ok(removed) => eprintln!(
                "[shard {}/{}] pruned {removed} stale corpus dir(s)",
                cli.shard_index + 1,
                cli.shard_total
            ),
            Err(err) => eprintln!("[warn] failed to prune stale shard corpora: {err}"),
        }
    }

    if !selected.is_empty() {
        let listed = fetch_cargo_fuzz_listed_targets(&cli.fuzz_dir)?;
        for target in &selected {
            if !listed.contains(target.as_str()) {
                return Err(format!(
                    "fuzz target `{target}` is not listed by `cargo +nightly fuzz list`"
                ));
            }
        }

        // Pre-build every assigned target sequentially so shared crate dependencies
        // compile once and parallel execution runs cleanly without Cargo lock fights.
        for target in &selected {
            eprintln!(
                "[shard {}/{}] building {target}",
                cli.shard_index + 1,
                cli.shard_total
            );
            run_cargo_fuzz_status(&cli.fuzz_dir, &["build", "--fuzz-dir"], &[target.as_str()])?;
        }
    }

    let worker_count = cli.concurrency.min(selected.len().max(1));
    let queue = Mutex::new(selected.clone().into_iter());
    let results: Mutex<Vec<FuzzTargetReport>> = Mutex::new(Vec::with_capacity(selected.len()));

    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            scope.spawn(|| {
                loop {
                    let next_target = {
                        let mut guard = queue.lock().expect("target queue mutex poisoned");
                        guard.next()
                    };
                    let Some(target) = next_target else {
                        break;
                    };
                    eprintln!(
                        "[shard {}/{}] fuzzing {target} ({}s)",
                        cli.shard_index + 1,
                        cli.shard_total,
                        cli.max_total_time
                    );
                    let report = execute_shard_target(&cli, &target);
                    eprintln!(
                        "[shard {}/{}] finished {target}: {} ({}s, runs={}, cov={}, ft={})",
                        cli.shard_index + 1,
                        cli.shard_total,
                        if report.passed { "PASS" } else { "FAIL" },
                        report.duration_secs,
                        report
                            .stats
                            .executed_units
                            .map_or_else(|| "-".to_owned(), |v| v.to_string()),
                        report
                            .stats
                            .cov
                            .map_or_else(|| "-".to_owned(), |v| v.to_string()),
                        report
                            .stats
                            .ft
                            .map_or_else(|| "-".to_owned(), |v| v.to_string()),
                    );
                    results.lock().expect("results mutex poisoned").push(report);
                }
            });
        }
    });

    let mut target_reports = results.into_inner().expect("results mutex poisoned");
    target_reports.sort_by(|a, b| a.target.cmp(&b.target));

    let shard_report = ShardReport {
        shard_index: cli.shard_index,
        shard_total: cli.shard_total,
        max_total_time: cli.max_total_time,
        targets: target_reports,
    };

    if let Some(ref json_path) = cli.report_json {
        if let Some(parent) = json_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|err| format!("failed to create `{}`: {err}", parent.display()))?;
        }
        let serialized = serde_json::to_string_pretty(&shard_report)
            .map_err(|err| format!("failed to serialize shard report: {err}"))?;
        fs::write(json_path, serialized)
            .map_err(|err| format!("failed to write `{}`: {err}", json_path.display()))?;
    }

    let heading = format!("Fuzz Shard {}/{}", cli.shard_index + 1, cli.shard_total);
    let summary = render_summary_markdown(&shard_report.targets, &heading, None);
    if let Some(ref summary_path) = cli.summary_md {
        write_or_append_markdown(summary_path, &summary)?;
    }

    let failed: Vec<&str> = shard_report
        .targets
        .iter()
        .filter(|t| !t.passed)
        .map(|t| t.target.as_str())
        .collect();
    if !failed.is_empty() {
        return Err(format!(
            "shard {}/{} failed for target(s): {}",
            cli.shard_index + 1,
            cli.shard_total,
            failed.join(", ")
        ));
    }

    Ok(())
}

fn failed_target_report(
    target: &str,
    started: Instant,
    used_dictionary: bool,
    crash_artifacts: Vec<String>,
    minimized_artifacts: Vec<String>,
    error_excerpt: String,
) -> FuzzTargetReport {
    FuzzTargetReport {
        target: target.to_owned(),
        passed: false,
        duration_secs: started.elapsed().as_secs(),
        stats: Default::default(),
        corpus_files: None,
        corpus_bytes: None,
        used_dictionary,
        crash_artifacts,
        minimized_artifacts,
        error_excerpt: Some(error_excerpt),
    }
}

fn execute_shard_target(cli: &RunShardArgs, target: &str) -> FuzzTargetReport {
    let started = Instant::now();
    let dict = match require_dictionary(&cli.fuzz_dir, target)
        .and_then(|path| validate_dictionary_file(&path).map(|()| path))
    {
        Ok(path) => path,
        Err(err) => {
            return failed_target_report(target, started, false, Vec::new(), Vec::new(), err);
        }
    };
    let used_dictionary = true;
    let existing_artifacts: BTreeSet<String> = list_target_artifacts(&cli.fuzz_dir, target)
        .into_iter()
        .collect();

    let seeds_dir = match verify_target_and_seeds(&cli.fuzz_dir, target) {
        Ok(dir) => dir,
        Err(err) => {
            return failed_target_report(
                target,
                started,
                used_dictionary,
                Vec::new(),
                Vec::new(),
                err,
            );
        }
    };

    // Replay committed seeds first so seed regressions fail fast with a clear signal.
    if let Err(err) = replay_seeds_captured(&cli.fuzz_dir, target, &seeds_dir, Some(dict.as_path()))
    {
        minimize_new_crash_artifacts(
            &cli.fuzz_dir,
            target,
            &existing_artifacts,
            cli.timeout_secs,
            cli.rss_limit_mb,
        );
        let (crash_artifacts, minimized_artifacts) =
            partition_artifacts(list_target_artifacts(&cli.fuzz_dir, target));
        return failed_target_report(
            target,
            started,
            used_dictionary,
            crash_artifacts,
            minimized_artifacts,
            err,
        );
    }

    let working_corpus = match TempDirGuard::create(target) {
        Ok(guard) => guard,
        Err(err) => {
            return failed_target_report(
                target,
                started,
                used_dictionary,
                Vec::new(),
                Vec::new(),
                err,
            );
        }
    };

    if let Err(err) = copy_seed_files(&seeds_dir, working_corpus.path()) {
        return failed_target_report(
            target,
            started,
            used_dictionary,
            Vec::new(),
            Vec::new(),
            err,
        );
    }

    let persistent_dir = cli.corpus_root.as_ref().map(|root| root.join(target));
    if let Some(ref dir) = persistent_dir
        && dir.is_dir()
        && let Err(err) = copy_corpus_files(dir, working_corpus.path())
    {
        return failed_target_report(
            target,
            started,
            used_dictionary,
            Vec::new(),
            Vec::new(),
            err,
        );
    }

    let fuzz_flags = match build_explore_libfuzzer_flags(
        cli.max_total_time,
        cli.timeout_secs,
        cli.rss_limit_mb,
        Some(dict.as_path()),
    ) {
        Ok(flags) => flags,
        Err(err) => {
            return failed_target_report(
                target,
                started,
                used_dictionary,
                Vec::new(),
                Vec::new(),
                err,
            );
        }
    };

    let corpus_arg = match path_to_str(working_corpus.path()) {
        Ok(arg) => arg,
        Err(err) => {
            return failed_target_report(
                target,
                started,
                used_dictionary,
                Vec::new(),
                Vec::new(),
                err,
            );
        }
    };

    let mut suffix = vec![target, corpus_arg, "--"];
    suffix.extend(fuzz_flags.iter().map(String::as_str));

    let (passed, stderr) =
        match run_cargo_fuzz_captured(&cli.fuzz_dir, &["run", "--fuzz-dir"], &suffix) {
            Ok((ok, captured_stderr)) => (ok, captured_stderr),
            Err(err) => (false, err),
        };

    let stats = parse_libfuzzer_stats(&stderr);
    let error_excerpt = if passed {
        None
    } else {
        minimize_new_crash_artifacts(
            &cli.fuzz_dir,
            target,
            &existing_artifacts,
            cli.timeout_secs,
            cli.rss_limit_mb,
        );
        extract_error_excerpt(&stderr)
    };
    let (crash_artifacts, minimized_artifacts) =
        partition_artifacts(list_target_artifacts(&cli.fuzz_dir, target));

    let (corpus_files, corpus_bytes) = if let Some(ref dir) = persistent_dir {
        match minimize_corpus(
            &cli.fuzz_dir,
            target,
            working_corpus.path(),
            dir,
            cli.timeout_secs,
            cli.rss_limit_mb,
            cli.max_corpus_bytes,
            Some(dict.as_path()),
        ) {
            Ok((files, bytes)) => (Some(files), Some(bytes)),
            Err(err) => {
                eprintln!("[warn] corpus minimization failed for {target}: {err}");
                measure_directory(dir).ok().unzip()
            }
        }
    } else {
        measure_directory(working_corpus.path()).ok().unzip()
    };

    FuzzTargetReport {
        target: target.to_owned(),
        passed,
        duration_secs: started.elapsed().as_secs(),
        stats,
        corpus_files,
        corpus_bytes,
        used_dictionary,
        crash_artifacts,
        minimized_artifacts,
        error_excerpt,
    }
}

fn run_summarize(args: impl Iterator<Item = String>) -> Result<(), String> {
    let cli = parse_summarize_args(args)?;
    if cli.show_help {
        print_help();
        return Ok(());
    }

    let shard_reports = load_shard_reports(&cli.reports_dir)?;
    let mut by_target: BTreeMap<String, FuzzTargetReport> = BTreeMap::new();
    for shard in shard_reports {
        for target_report in shard.targets {
            by_target.insert(target_report.target.clone(), target_report);
        }
    }
    let all_targets: Vec<FuzzTargetReport> = by_target.into_values().collect();

    let summary = render_summary_markdown(
        &all_targets,
        "Continuous Fuzzing Summary",
        cli.run_url.as_deref(),
    );
    if let Some(ref summary_path) = cli.summary_md {
        write_or_append_markdown(summary_path, &summary)?;
    } else {
        print!("{summary}");
    }

    if let Some(ref issue_path) = cli.issue_body {
        if let Some(issue_md) = render_issue_markdown(&all_targets, cli.run_url.as_deref()) {
            if let Some(parent) = issue_path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)
                    .map_err(|err| format!("failed to create `{}`: {err}", parent.display()))?;
            }
            fs::write(issue_path, issue_md)
                .map_err(|err| format!("failed to write `{}`: {err}", issue_path.display()))?;
        } else if issue_path.exists() {
            let _ = fs::remove_file(issue_path);
        }
    }

    Ok(())
}

/// Discovers all fuzz targets from `<fuzz_dir>/Cargo.toml`, verifies every
/// `fuzz_targets/*.rs` file is registered (no orphans), ensures every target
/// has a non-empty `seeds/<target>/` directory and a valid, non-empty
/// `dicts/<target>.dict` file, and rejects orphaned dictionaries.
pub(crate) fn discover_targets(fuzz_dir: &Path) -> Result<Vec<String>, String> {
    let manifest_path = fuzz_dir.join("Cargo.toml");
    let manifest = fs::read_to_string(&manifest_path)
        .map_err(|err| format!("failed to read `{}`: {err}", manifest_path.display()))?;

    let mut manifest_targets = BTreeSet::new();
    let mut in_bin_section = false;
    let mut current_name: Option<String> = None;
    let mut current_path: Option<String> = None;

    let flush_bin = |name: &mut Option<String>,
                     path: &mut Option<String>,
                     out: &mut BTreeSet<String>|
     -> Result<(), String> {
        if let Some(bin_name) = name.take() {
            validate_target_name(&bin_name)?;
            let expected_file = format!("fuzz_targets/{bin_name}.rs");
            let expected_dir = format!("fuzz_targets/{bin_name}/main.rs");
            if let Some(actual_path) = path.take()
                && actual_path != expected_file
                && actual_path != expected_dir
            {
                return Err(format!(
                    "fuzz target `{bin_name}` has path `{actual_path}` (expected `{expected_file}` or `{expected_dir}`)"
                ));
            }
            if !out.insert(bin_name.clone()) {
                return Err(format!(
                    "duplicate `[[bin]]` entry `{bin_name}` in fuzz/Cargo.toml"
                ));
            }
        } else {
            *path = None;
        }
        Ok(())
    };

    for raw_line in manifest.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line == "[[bin]]" {
            flush_bin(&mut current_name, &mut current_path, &mut manifest_targets)?;
            in_bin_section = true;
            continue;
        }
        if line.starts_with('[') {
            flush_bin(&mut current_name, &mut current_path, &mut manifest_targets)?;
            in_bin_section = false;
            continue;
        }
        if !in_bin_section {
            continue;
        }
        if let Some((key, val)) = line.split_once('=') {
            let key = key.trim();
            let val = val.trim().trim_matches('"');
            match key {
                "name" => current_name = Some(val.to_owned()),
                "path" => current_path = Some(val.to_owned()),
                _ => {}
            }
        }
    }
    flush_bin(&mut current_name, &mut current_path, &mut manifest_targets)?;

    if manifest_targets.is_empty() {
        return Err(format!(
            "no `[[bin]]` fuzz targets found in `{}`",
            manifest_path.display()
        ));
    }

    // Verify no orphaned `fuzz_targets/*.rs` files or `fuzz_targets/*/` directories exist outside `fuzz/Cargo.toml`.
    let targets_dir = fuzz_dir.join("fuzz_targets");
    let entries = fs::read_dir(&targets_dir)
        .map_err(|err| format!("failed to read `{}`: {err}", targets_dir.display()))?;
    for entry in entries {
        let entry = entry
            .map_err(|err| format!("failed to read entry in `{}`: {err}", targets_dir.display()))?;
        let path = entry.path();
        if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if !manifest_targets.contains(stem) {
                return Err(format!(
                    "orphaned fuzz target source `{}` is not registered in `{}`",
                    path.display(),
                    manifest_path.display()
                ));
            }
        } else if path.is_dir() {
            let Some(dir_name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if !manifest_targets.contains(dir_name) {
                return Err(format!(
                    "orphaned fuzz target directory `{}` is not registered in `{}`",
                    path.display(),
                    manifest_path.display()
                ));
            }
        }
    }

    // Verify source file + non-empty seeds directory + required non-empty dict for every registered target.
    let targets: Vec<String> = manifest_targets.iter().cloned().collect();
    for target in &targets {
        verify_target_and_seeds(fuzz_dir, target)?;
        let dict_path = require_dictionary(fuzz_dir, target)?;
        validate_dictionary_file(&dict_path)?;
    }

    // Reject orphaned `dicts/*.dict` files whose target is not registered.
    let dicts_dir = fuzz_dir.join("dicts");
    if dicts_dir.is_dir() {
        let dict_entries = fs::read_dir(&dicts_dir)
            .map_err(|err| format!("failed to read `{}`: {err}", dicts_dir.display()))?;
        for entry in dict_entries {
            let entry = entry.map_err(|err| {
                format!("failed to read entry in `{}`: {err}", dicts_dir.display())
            })?;
            let path = entry.path();
            if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("dict") {
                let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                if !manifest_targets.contains(stem) {
                    return Err(format!(
                        "orphaned fuzz dictionary `{}` has no matching target in `{}`",
                        path.display(),
                        manifest_path.display()
                    ));
                }
            }
        }
    }

    Ok(targets)
}

fn stable_target_shard(target: &str, shard_total: usize) -> usize {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in target.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    usize::try_from(hash % (shard_total as u64)).unwrap_or(0)
}

fn select_shard_targets(
    all_targets: &[String],
    shard_index: usize,
    shard_total: usize,
) -> Result<Vec<String>, String> {
    if shard_total == 0 {
        return Err("`shard_total` must be greater than zero".to_owned());
    }
    if shard_index >= shard_total {
        return Err(format!(
            "`shard_index` ({shard_index}) must be less than `shard_total` ({shard_total})"
        ));
    }
    Ok(all_targets
        .iter()
        .filter(|target| stable_target_shard(target, shard_total) == shard_index)
        .cloned()
        .collect())
}

fn prune_stale_shard_corpora(corpus_root: &Path, assigned: &[String]) -> Result<usize, String> {
    let keep: BTreeSet<&str> = assigned.iter().map(String::as_str).collect();
    let entries = fs::read_dir(corpus_root)
        .map_err(|err| format!("failed to read `{}`: {err}", corpus_root.display()))?;
    let mut removed = 0usize;
    for entry in entries {
        let entry = entry
            .map_err(|err| format!("failed to read entry in `{}`: {err}", corpus_root.display()))?;
        let path = entry.path();
        if path.is_dir()
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
            && !keep.contains(name)
        {
            fs::remove_dir_all(&path).map_err(|err| {
                format!("failed to remove stale corpus `{}`: {err}", path.display())
            })?;
            removed += 1;
        }
    }
    Ok(removed)
}

fn require_dictionary(fuzz_dir: &Path, target: &str) -> Result<PathBuf, String> {
    let path = fuzz_dir.join("dicts").join(format!("{target}.dict"));
    if path.is_file() {
        Ok(path)
    } else {
        Err(format!(
            "missing fuzz dictionary `{}` for target `{target}`",
            path.display()
        ))
    }
}

fn validate_dictionary_file(path: &Path) -> Result<(), String> {
    let content = fs::read_to_string(path)
        .map_err(|err| format!("failed to read dictionary `{}`: {err}", path.display()))?;
    let mut entry_count = 0usize;
    for (idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let quoted = if line.starts_with('"') {
            line
        } else if let Some((key, value)) = line.split_once('=') {
            let key = key.trim();
            if key.is_empty()
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return Err(format!(
                    "invalid dictionary key in `{}` line {}: `{line}`",
                    path.display(),
                    idx + 1
                ));
            }
            value.trim()
        } else {
            return Err(format!(
                "invalid dictionary entry in `{}` line {}: `{line}`",
                path.display(),
                idx + 1
            ));
        };
        if !is_valid_libfuzzer_quoted_token(quoted) {
            return Err(format!(
                "invalid quoted dictionary value in `{}` line {}: `{line}`",
                path.display(),
                idx + 1
            ));
        }
        entry_count += 1;
    }
    if entry_count == 0 {
        return Err(format!(
            "fuzz dictionary `{}` contains no entries",
            path.display()
        ));
    }
    Ok(())
}

fn is_valid_libfuzzer_quoted_token(token: &str) -> bool {
    let bytes = token.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'"' || bytes[bytes.len() - 1] != b'"' {
        return false;
    }
    let mut i = 1;
    let end = bytes.len() - 1;
    while i < end {
        match bytes[i] {
            b'"' => return false,
            b'\\' => {
                i += 1;
                if i >= end {
                    return false;
                }
                match bytes[i] {
                    b'\\' | b'"' => i += 1,
                    b'x' => {
                        if i + 2 >= end
                            || !bytes[i + 1].is_ascii_hexdigit()
                            || !bytes[i + 2].is_ascii_hexdigit()
                        {
                            return false;
                        }
                        i += 3;
                    }
                    _ => return false,
                }
            }
            _ => i += 1,
        }
    }
    true
}

fn build_explore_libfuzzer_flags(
    max_total_time: u64,
    timeout_secs: u64,
    rss_limit_mb: u64,
    dict: Option<&Path>,
) -> Result<Vec<String>, String> {
    let mut flags = vec![
        format!("-max_total_time={max_total_time}"),
        format!("-timeout={timeout_secs}"),
        format!("-rss_limit_mb={rss_limit_mb}"),
        "-print_final_stats=1".to_owned(),
    ];
    if let Some(dict_path) = dict {
        flags.push(format!("-dict={}", path_to_str(dict_path)?));
    }
    Ok(flags)
}

fn replay_seeds(fuzz_dir: &Path, target: &str, seeds_dir: &Path, dev: bool) -> Result<(), String> {
    let seeds_arg = path_to_str(seeds_dir)?;
    let dict = require_dictionary(fuzz_dir, target)?;
    validate_dictionary_file(&dict)?;
    let dict_flag = format!("-dict={}", path_to_str(&dict)?);
    let timeout_flag = format!("-timeout={DEFAULT_TIMEOUT_SECS}");
    let rss_flag = format!("-rss_limit_mb={DEFAULT_RSS_LIMIT_MB}");

    let prefix: &[&str] = if dev {
        &["run", "--dev", "--fuzz-dir"]
    } else {
        &["run", "--fuzz-dir"]
    };
    let suffix = vec![
        target,
        seeds_arg,
        "--",
        "-runs=0",
        timeout_flag.as_str(),
        rss_flag.as_str(),
        dict_flag.as_str(),
    ];
    run_cargo_fuzz_status(fuzz_dir, prefix, &suffix)
}

fn replay_seeds_captured(
    fuzz_dir: &Path,
    target: &str,
    seeds_dir: &Path,
    dict: Option<&Path>,
) -> Result<(), String> {
    let seeds_arg = path_to_str(seeds_dir)?;
    let dict_flag = dict
        .map(|path| path_to_str(path).map(|s| format!("-dict={s}")))
        .transpose()?;
    let timeout_flag = format!("-timeout={DEFAULT_TIMEOUT_SECS}");
    let rss_flag = format!("-rss_limit_mb={DEFAULT_RSS_LIMIT_MB}");

    let mut suffix = vec![
        target,
        seeds_arg,
        "--",
        "-runs=0",
        timeout_flag.as_str(),
        rss_flag.as_str(),
    ];
    if let Some(ref flag) = dict_flag {
        suffix.push(flag.as_str());
    }
    let (ok, stderr) = run_cargo_fuzz_captured(fuzz_dir, &["run", "--fuzz-dir"], &suffix)?;
    if ok {
        Ok(())
    } else {
        Err(extract_error_excerpt(&stderr)
            .unwrap_or_else(|| format!("seed replay failed for `{target}`")))
    }
}

#[allow(clippy::too_many_arguments)]
fn minimize_corpus(
    fuzz_dir: &Path,
    target: &str,
    working_corpus: &Path,
    persistent_dir: &Path,
    timeout_secs: u64,
    rss_limit_mb: u64,
    max_corpus_bytes: u64,
    dict: Option<&Path>,
) -> Result<(usize, u64), String> {
    let minimized_tmp = TempDirGuard::create(&format!("{target}-merge"))?;
    let min_arg = path_to_str(minimized_tmp.path())?;
    let work_arg = path_to_str(working_corpus)?;
    let timeout_flag = format!("-timeout={timeout_secs}");
    let rss_flag = format!("-rss_limit_mb={rss_limit_mb}");
    let dict_flag = dict
        .map(|path| path_to_str(path).map(|s| format!("-dict={s}")))
        .transpose()?;

    let mut suffix = vec![
        target,
        min_arg,
        work_arg,
        "--",
        "-merge=1",
        timeout_flag.as_str(),
        rss_flag.as_str(),
    ];
    if let Some(ref flag) = dict_flag {
        suffix.push(flag.as_str());
    }

    let (ok, stderr) = run_cargo_fuzz_captured(fuzz_dir, &["run", "--fuzz-dir"], &suffix)?;
    if !ok {
        return Err(extract_error_excerpt(&stderr)
            .unwrap_or_else(|| format!("`libFuzzer -merge=1` failed for `{target}`")));
    }

    let (files, bytes) = prune_corpus_to_cap(minimized_tmp.path(), max_corpus_bytes)?;
    replace_directory_contents(minimized_tmp.path(), persistent_dir)?;
    Ok((files, bytes))
}

/// Enforces a byte budget on a minimized corpus directory by keeping the
/// smallest inputs first and removing any overflow files.
fn prune_corpus_to_cap(dir: &Path, max_bytes: u64) -> Result<(usize, u64), String> {
    let mut entries: Vec<(u64, PathBuf)> = Vec::new();
    for path in collect_seed_files(dir)? {
        let len = fs::metadata(&path)
            .map_err(|err| format!("failed to stat `{}`: {err}", path.display()))?
            .len();
        entries.push((len, path));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut kept_files = 0usize;
    let mut kept_bytes = 0u64;
    for (len, path) in entries {
        if kept_files == 0 || kept_bytes.saturating_add(len) <= max_bytes {
            kept_files += 1;
            kept_bytes = kept_bytes.saturating_add(len);
        } else {
            fs::remove_file(&path)
                .map_err(|err| format!("failed to prune `{}`: {err}", path.display()))?;
        }
    }

    Ok((kept_files, kept_bytes))
}

fn replace_directory_contents(src_dir: &Path, dst_dir: &Path) -> Result<(), String> {
    if dst_dir.exists() {
        fs::remove_dir_all(dst_dir)
            .map_err(|err| format!("failed to clear `{}`: {err}", dst_dir.display()))?;
    }
    fs::create_dir_all(dst_dir)
        .map_err(|err| format!("failed to create `{}`: {err}", dst_dir.display()))?;
    copy_seed_files(src_dir, dst_dir)?;
    Ok(())
}

fn measure_directory(dir: &Path) -> Result<(usize, u64), String> {
    if !dir.is_dir() {
        return Ok((0, 0));
    }
    let files = collect_seed_files(dir)?;
    let mut total_bytes = 0u64;
    for file in &files {
        total_bytes = total_bytes.saturating_add(
            fs::metadata(file)
                .map_err(|err| format!("failed to stat `{}`: {err}", file.display()))?
                .len(),
        );
    }
    Ok((files.len(), total_bytes))
}

fn list_target_artifacts(fuzz_dir: &Path, target: &str) -> Vec<String> {
    let dir = fuzz_dir.join("artifacts").join(target);
    let Ok(files) = collect_seed_files(&dir) else {
        return Vec::new();
    };
    files
        .into_iter()
        .filter_map(|p| p.file_name().and_then(|n| n.to_str()).map(str::to_owned))
        .collect()
}

fn select_tmin_candidates(
    all_artifacts: &[String],
    existing_artifacts: &BTreeSet<String>,
) -> Vec<String> {
    all_artifacts
        .iter()
        .filter(|name| !existing_artifacts.contains(name.as_str()))
        .filter(|name| name.starts_with("crash-") || name.starts_with("oom-"))
        .take(MAX_TMIN_ARTIFACTS_PER_TARGET)
        .cloned()
        .collect()
}

fn partition_artifacts(all_artifacts: Vec<String>) -> (Vec<String>, Vec<String>) {
    let mut raw = Vec::new();
    let mut minimized = Vec::new();
    for name in all_artifacts {
        if name.starts_with("minimized-from-") {
            minimized.push(name);
        } else {
            raw.push(name);
        }
    }
    (raw, minimized)
}

fn minimize_new_crash_artifacts(
    fuzz_dir: &Path,
    target: &str,
    existing_artifacts: &BTreeSet<String>,
    timeout_secs: u64,
    rss_limit_mb: u64,
) {
    let current = list_target_artifacts(fuzz_dir, target);
    let candidates = select_tmin_candidates(&current, existing_artifacts);
    if candidates.is_empty() {
        return;
    }

    let runs_flag = DEFAULT_TMIN_RUNS.to_string();
    let timeout_flag = format!("-timeout={timeout_secs}");
    let rss_flag = format!("-rss_limit_mb={rss_limit_mb}");
    let max_time_flag = format!("-max_total_time={DEFAULT_TMIN_MAX_TIME_SECS}");

    for name in candidates {
        let artifact_path = fuzz_dir.join("artifacts").join(target).join(&name);
        let Ok(artifact_arg) = path_to_str(&artifact_path) else {
            continue;
        };
        eprintln!("[tmin] minimizing {target}/{name}");
        match run_cargo_fuzz_captured(
            fuzz_dir,
            &["tmin", "--fuzz-dir"],
            &[
                "--runs",
                runs_flag.as_str(),
                target,
                artifact_arg,
                "--",
                timeout_flag.as_str(),
                rss_flag.as_str(),
                max_time_flag.as_str(),
            ],
        ) {
            Ok((true, _)) => {}
            Ok((false, stderr)) => {
                let reason = extract_error_excerpt(&stderr)
                    .unwrap_or_else(|| "non-zero exit status".to_owned());
                eprintln!("[warn] `cargo fuzz tmin` failed for {target}/{name}: {reason}");
            }
            Err(err) => {
                eprintln!("[warn] `cargo fuzz tmin` error for {target}/{name}: {err}");
            }
        }
    }
}

pub(crate) fn write_or_append_markdown(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create `{}`: {err}", parent.display()))?;
    }
    use std::io::Write;
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|err| format!("failed to open `{}`: {err}", path.display()))?;
    file.write_all(content.as_bytes())
        .map_err(|err| format!("failed to write `{}`: {err}", path.display()))
}

pub(crate) fn verify_target_and_seeds(fuzz_dir: &Path, target: &str) -> Result<PathBuf, String> {
    let target_file = fuzz_dir.join("fuzz_targets").join(format!("{target}.rs"));
    let target_dir = fuzz_dir.join("fuzz_targets").join(target);
    let target_main = target_dir.join("main.rs");

    match (target_file.is_file(), target_dir.exists()) {
        (true, true) => {
            return Err(format!(
                "ambiguous fuzz target `{target}`: both `{}` and `{}` exist",
                target_file.display(),
                target_dir.display()
            ));
        }
        (true, false) => {}
        (false, true) => {
            if !target_main.is_file() {
                return Err(format!(
                    "missing fuzz target entrypoint `{}`",
                    target_main.display()
                ));
            }
        }
        (false, false) => {
            return Err(format!(
                "missing fuzz target source `{}` (or `{}`)",
                target_file.display(),
                target_main.display()
            ));
        }
    }

    let seeds_dir = fuzz_dir.join("seeds").join(target);
    let seed_files = collect_seed_files(&seeds_dir)?;
    if seed_files.is_empty() {
        return Err(format!(
            "seed directory `{}` contains no seed files",
            seeds_dir.display()
        ));
    }

    Ok(seeds_dir)
}

fn collect_seed_files(seeds_dir: &Path) -> Result<Vec<PathBuf>, String> {
    if !seeds_dir.is_dir() {
        return Err(format!("missing seed directory `{}`", seeds_dir.display()));
    }

    let entries = fs::read_dir(seeds_dir)
        .map_err(|err| format!("failed to read `{}`: {err}", seeds_dir.display()))?;
    let mut files = Vec::new();
    for entry in entries {
        let entry = entry
            .map_err(|err| format!("failed to read entry in `{}`: {err}", seeds_dir.display()))?;
        let path = entry.path();
        if path.is_file() {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

pub(crate) fn copy_seed_files(seeds_dir: &Path, dst_dir: &Path) -> Result<usize, String> {
    let seed_files = collect_seed_files(seeds_dir)?;
    for src in &seed_files {
        let Some(file_name) = src.file_name() else {
            continue;
        };
        let dst = dst_dir.join(file_name);
        fs::copy(src, &dst).map_err(|err| {
            format!(
                "failed to copy seed `{}` to `{}`: {err}",
                src.display(),
                dst.display()
            )
        })?;
    }
    Ok(seed_files.len())
}

pub(crate) fn copy_corpus_files(corpus_dir: &Path, dst_dir: &Path) -> Result<usize, String> {
    let files = collect_seed_files(corpus_dir)?;
    let mut copied = 0usize;
    for src in &files {
        let Some(file_name) = src.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let mut dst = dst_dir.join(file_name);
        if dst.exists() {
            let mut seq = 0usize;
            loop {
                let candidate = dst_dir.join(format!("cached_{seq}_{file_name}"));
                if !candidate.exists() {
                    dst = candidate;
                    break;
                }
                seq += 1;
            }
        }
        fs::copy(src, &dst).map_err(|err| {
            format!(
                "failed to copy corpus entry `{}` to `{}`: {err}",
                src.display(),
                dst.display()
            )
        })?;
        copied += 1;
    }
    Ok(copied)
}

fn fetch_cargo_fuzz_listed_targets(fuzz_dir: &Path) -> Result<BTreeSet<String>, String> {
    let fuzz_dir_arg = path_to_str(fuzz_dir)?;
    let output = crate::clean_cargo_command()
        .args(["+nightly", "fuzz", "list", "--fuzz-dir", fuzz_dir_arg])
        .stderr(Stdio::inherit())
        .output()
        .map_err(|err| format!("failed to run `cargo +nightly fuzz list`: {err}"))?;

    if !output.status.success() {
        return Err(format!(
            "`cargo +nightly fuzz list --fuzz-dir {fuzz_dir_arg}` exited with {}",
            output.status
        ));
    }

    let stdout = String::from_utf8(output.stdout)
        .map_err(|err| format!("`cargo +nightly fuzz list` emitted non-UTF-8 output: {err}"))?;
    Ok(stdout
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect())
}

fn verify_listed_by_cargo_fuzz(fuzz_dir: &Path, target: &str) -> Result<(), String> {
    let listed = fetch_cargo_fuzz_listed_targets(fuzz_dir)?;
    if !listed.contains(target) {
        return Err(format!(
            "fuzz target `{target}` is not listed by `cargo +nightly fuzz list` (found: [{}])",
            listed.into_iter().collect::<Vec<_>>().join(", ")
        ));
    }
    Ok(())
}

pub(crate) fn run_cargo_fuzz_status(
    fuzz_dir: &Path,
    prefix: &[&str],
    suffix: &[&str],
) -> Result<(), String> {
    let fuzz_dir_arg = path_to_str(fuzz_dir)?;
    let status = crate::clean_cargo_command()
        .arg("+nightly")
        .arg("fuzz")
        .args(prefix)
        .arg(fuzz_dir_arg)
        .args(suffix)
        .status()
        .map_err(|err| format!("failed to run `cargo +nightly fuzz`: {err}"))?;

    if !status.success() {
        return Err(format!("`cargo +nightly fuzz` exited with {status}"));
    }

    Ok(())
}

fn run_cargo_fuzz_captured(
    fuzz_dir: &Path,
    prefix: &[&str],
    suffix: &[&str],
) -> Result<(bool, String), String> {
    let fuzz_dir_arg = path_to_str(fuzz_dir)?;
    let output = crate::clean_cargo_command()
        .arg("+nightly")
        .arg("fuzz")
        .args(prefix)
        .arg(fuzz_dir_arg)
        .args(suffix)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|err| format!("failed to run `cargo +nightly fuzz`: {err}"))?;

    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    Ok((output.status.success(), stderr))
}

pub(crate) fn path_to_str(path: &Path) -> Result<&str, String> {
    path.to_str()
        .ok_or_else(|| format!("non-UTF-8 path `{}`", path.display()))
}

pub(crate) struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    pub(crate) fn create(label: &str) -> Result<Self, String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "aioduct-fuzz-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).map_err(|err| {
            format!(
                "failed to create temporary corpus directory `{}`: {err}",
                path.display()
            )
        })?;
        Ok(Self { path })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_check_arguments() {
        let all_dev = parse_check_args(["--all", "--dev"].into_iter().map(str::to_owned)).unwrap();
        assert!(all_dev.all);
        assert!(all_dev.dev);
        assert!(all_dev.target.is_none());

        let single = parse_check_args(
            ["--target", "parse_forwarded", "--dev"]
                .into_iter()
                .map(str::to_owned),
        )
        .unwrap();
        assert!(!single.all);
        assert!(single.dev);
        assert_eq!(single.target.as_deref(), Some("parse_forwarded"));

        let default_release = parse_check_args(["--all"].into_iter().map(str::to_owned)).unwrap();
        assert!(default_release.all);
        assert!(!default_release.dev);

        assert!(parse_check_args(std::iter::empty()).is_err());
        assert!(
            parse_check_args(
                ["--all", "--target", "parse_forwarded"]
                    .into_iter()
                    .map(str::to_owned)
            )
            .is_err()
        );
    }

    #[test]
    fn validates_explore_and_shard_arguments() {
        let parsed = parse_explore_args(
            [
                "--target",
                "parse_forwarded",
                "--max-total-time",
                "300",
                "--corpus-dir",
                "fuzz/corpus/parse_forwarded",
                "--timeout",
                "15",
                "--rss-limit-mb",
                "1024",
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .unwrap();
        assert_eq!(parsed.target, "parse_forwarded");
        assert_eq!(parsed.max_total_time, 300);
        assert_eq!(parsed.timeout_secs, 15);
        assert_eq!(parsed.rss_limit_mb, 1024);
        assert_eq!(
            parsed.corpus_dir.as_deref(),
            Some(Path::new("fuzz/corpus/parse_forwarded"))
        );

        assert!(
            parse_explore_args(
                ["--target", "parse_forwarded", "--max-total-time", "0"]
                    .into_iter()
                    .map(str::to_owned),
            )
            .is_err()
        );
        assert!(
            parse_explore_args(
                ["--target", "../escape", "--max-total-time", "10"]
                    .into_iter()
                    .map(str::to_owned),
            )
            .is_err()
        );

        let shard = parse_run_shard_args(
            [
                "--shard-index",
                "2",
                "--shard-total",
                "6",
                "--max-total-time",
                "120",
                "--concurrency",
                "4",
                "--targets",
                "parse_sse, parse_digest_auth",
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .unwrap();
        assert_eq!(shard.shard_index, 2);
        assert_eq!(shard.shard_total, 6);
        assert_eq!(shard.concurrency, 4);
        assert_eq!(
            shard.targets_override,
            Some(vec!["parse_sse".to_owned(), "parse_digest_auth".to_owned()])
        );

        assert!(
            parse_run_shard_args(
                [
                    "--shard-index",
                    "6",
                    "--shard-total",
                    "6",
                    "--max-total-time",
                    "120"
                ]
                .into_iter()
                .map(str::to_owned),
            )
            .is_err()
        );
    }

    #[test]
    fn discovers_targets_rejects_orphans_and_shards_evenly() {
        let guard = TempDirGuard::create("discover-test").unwrap();
        let fuzz_dir = guard.path();
        fs::create_dir_all(fuzz_dir.join("fuzz_targets")).unwrap();
        fs::create_dir_all(fuzz_dir.join("seeds/alpha")).unwrap();
        fs::create_dir_all(fuzz_dir.join("seeds/beta")).unwrap();
        fs::create_dir_all(fuzz_dir.join("seeds/gamma")).unwrap();
        fs::write(
            fuzz_dir.join("Cargo.toml"),
            r#"
[package]
name = "demo-fuzz"
version = "0.0.0"

[[bin]]
name = "gamma"
path = "fuzz_targets/gamma.rs"

[[bin]]
name = "alpha"
path = "fuzz_targets/alpha.rs"

[[bin]]
name = "beta"
path = "fuzz_targets/beta.rs"
"#,
        )
        .unwrap();
        fs::create_dir_all(fuzz_dir.join("dicts")).unwrap();
        for name in ["alpha", "beta", "gamma"] {
            fs::write(
                fuzz_dir.join(format!("fuzz_targets/{name}.rs")),
                "// target",
            )
            .unwrap();
            fs::write(fuzz_dir.join(format!("seeds/{name}/01.txt")), "seed").unwrap();
            fs::write(fuzz_dir.join(format!("dicts/{name}.dict")), "\"seed\"\n").unwrap();
        }

        let targets = discover_targets(fuzz_dir).unwrap();
        assert_eq!(targets, vec!["alpha", "beta", "gamma"]);
        // Partition must be disjoint and complete across all shards.
        let s0 = select_shard_targets(&targets, 0, 2).unwrap();
        let s1 = select_shard_targets(&targets, 1, 2).unwrap();
        let mut combined: Vec<String> = s0.into_iter().chain(s1).collect();
        combined.sort();
        assert_eq!(combined, targets);

        // Inserting a new target must NOT move any existing target's shard.
        let expanded = vec![
            "aaa_new".to_owned(),
            "alpha".to_owned(),
            "beta".to_owned(),
            "gamma".to_owned(),
        ];
        for existing in &targets {
            assert_eq!(
                stable_target_shard(existing, 6),
                stable_target_shard(existing, 6)
            );
            let before = (0..6)
                .find(|&idx| {
                    select_shard_targets(&targets, idx, 6)
                        .unwrap()
                        .contains(existing)
                })
                .unwrap();
            let after = (0..6)
                .find(|&idx| {
                    select_shard_targets(&expanded, idx, 6)
                        .unwrap()
                        .contains(existing)
                })
                .unwrap();
            assert_eq!(before, after, "target `{existing}` changed shard");
        }

        // Missing dictionary must fail discovery.
        let beta_dict = fuzz_dir.join("dicts/beta.dict");
        fs::remove_file(&beta_dict).unwrap();
        let err = discover_targets(fuzz_dir).unwrap_err();
        assert!(err.contains("missing fuzz dictionary"));

        // Comment-only/empty dictionary must fail discovery.
        fs::write(&beta_dict, "# comment only\n   \n").unwrap();
        let err = discover_targets(fuzz_dir).unwrap_err();
        assert!(err.contains("contains no entries"));

        // Orphaned dictionary must fail discovery.
        fs::write(&beta_dict, "\"seed\"\n").unwrap();
        let orphan_dict = fuzz_dir.join("dicts/orphan.dict");
        fs::write(&orphan_dict, "\"orphan\"\n").unwrap();
        let err = discover_targets(fuzz_dir).unwrap_err();
        assert!(err.contains("orphaned fuzz dictionary"));
        fs::remove_file(&orphan_dict).unwrap();

        // An unregistered target `.rs` file must fail discovery.
        fs::write(fuzz_dir.join("fuzz_targets/orphan.rs"), "// orphan").unwrap();
        let err = discover_targets(fuzz_dir).unwrap_err();
        assert!(err.contains("orphaned fuzz target source"));
        fs::remove_file(fuzz_dir.join("fuzz_targets/orphan.rs")).unwrap();

        // An unregistered target subdirectory must fail discovery.
        fs::create_dir_all(fuzz_dir.join("fuzz_targets/orphan_dir")).unwrap();
        let err = discover_targets(fuzz_dir).unwrap_err();
        assert!(err.contains("orphaned fuzz target directory"));
        fs::remove_dir_all(fuzz_dir.join("fuzz_targets/orphan_dir")).unwrap();
    }

    #[test]
    fn discovers_multifile_targets_and_rejects_ambiguous_or_invalid_paths() {
        let guard = TempDirGuard::create("discover-multifile").unwrap();
        let fuzz_dir = guard.path();
        fs::create_dir_all(fuzz_dir.join("fuzz_targets/multi")).unwrap();
        fs::create_dir_all(fuzz_dir.join("seeds/multi")).unwrap();
        fs::create_dir_all(fuzz_dir.join("dicts")).unwrap();
        fs::write(
            fuzz_dir.join("Cargo.toml"),
            r#"
[package]
name = "demo-fuzz"
version = "0.0.0"

[[bin]]
name = "multi"
path = "fuzz_targets/multi/main.rs"
"#,
        )
        .unwrap();
        fs::write(fuzz_dir.join("fuzz_targets/multi/main.rs"), "// main").unwrap();
        fs::write(fuzz_dir.join("fuzz_targets/multi/helper.rs"), "// helper").unwrap();
        fs::write(fuzz_dir.join("seeds/multi/01.bin"), "seed").unwrap();
        fs::write(fuzz_dir.join("dicts/multi.dict"), "\"seed\"\n").unwrap();

        let targets = discover_targets(fuzz_dir).unwrap();
        assert_eq!(targets, vec!["multi"]);

        // Having both `<target>.rs` and `<target>/` is ambiguous and must fail.
        fs::write(fuzz_dir.join("fuzz_targets/multi.rs"), "// dup").unwrap();
        let err = discover_targets(fuzz_dir).unwrap_err();
        assert!(err.contains("ambiguous fuzz target"), "{err}");
        fs::remove_file(fuzz_dir.join("fuzz_targets/multi.rs")).unwrap();

        // Missing `main.rs` inside target directory must fail.
        fs::remove_file(fuzz_dir.join("fuzz_targets/multi/main.rs")).unwrap();
        let err = discover_targets(fuzz_dir).unwrap_err();
        assert!(err.contains("missing fuzz target entrypoint"), "{err}");
        fs::write(fuzz_dir.join("fuzz_targets/multi/main.rs"), "// main").unwrap();

        // Invalid `path` in Cargo.toml must fail.
        fs::write(
            fuzz_dir.join("Cargo.toml"),
            r#"
[package]
name = "demo-fuzz"
version = "0.0.0"

[[bin]]
name = "multi"
path = "fuzz_targets/multi/wrong.rs"
"#,
        )
        .unwrap();
        let err = discover_targets(fuzz_dir).unwrap_err();
        assert!(
            err.contains("expected `fuzz_targets/multi.rs` or `fuzz_targets/multi/main.rs`"),
            "{err}"
        );
    }

    #[test]
    fn prunes_stale_shard_corpora_and_validates_dictionaries() {
        let guard = TempDirGuard::create("prune-shard-dict").unwrap();
        let root = guard.path().join("corpus");
        fs::create_dir_all(root.join("keep_me")).unwrap();
        fs::create_dir_all(root.join("zombie")).unwrap();
        let removed = prune_stale_shard_corpora(&root, &["keep_me".to_owned()]).unwrap();
        assert_eq!(removed, 1);
        assert!(root.join("keep_me").is_dir());
        assert!(!root.join("zombie").exists());

        let dict = guard.path().join("sample.dict");
        fs::write(&dict, "# comment\n\"hello\"\nkw=\"\\x0d\\x0a\\\\\\\"\"\n").unwrap();
        validate_dictionary_file(&dict).unwrap();

        for bad in [
            "",
            "# comment only\n   \n",
            "unquoted\n",
            "\"unterminated\n",
            "\"bad\\z\"\n",
            "\"bad\\x1\"\n",
            "bad key=\"x\"\n",
        ] {
            fs::write(&dict, bad).unwrap();
            assert!(
                validate_dictionary_file(&dict).is_err(),
                "expected invalid dict error for {bad:?}"
            );
        }
    }

    #[test]
    fn prunes_corpus_to_cap_keeping_smallest_entries() {
        let guard = TempDirGuard::create("prune-test").unwrap();
        let dir = guard.path();
        fs::write(dir.join("a"), vec![b'x'; 10]).unwrap();
        fs::write(dir.join("b"), vec![b'y'; 20]).unwrap();
        fs::write(dir.join("c"), vec![b'z'; 40]).unwrap();

        let (files, bytes) = prune_corpus_to_cap(dir, 35).unwrap();
        assert_eq!((files, bytes), (2, 30));
        assert!(dir.join("a").exists());
        assert!(dir.join("b").exists());
        assert!(!dir.join("c").exists());
    }

    #[test]
    fn requires_dictionary_and_adds_flag() {
        let guard = TempDirGuard::create("dict-test").unwrap();
        let fuzz_dir = guard.path();
        let err = require_dictionary(fuzz_dir, "parse_sse").unwrap_err();
        assert!(err.contains("missing fuzz dictionary"));

        fs::create_dir_all(fuzz_dir.join("dicts")).unwrap();
        let dict_path = fuzz_dir.join("dicts/parse_sse.dict");
        fs::write(&dict_path, "\"data:\"\n").unwrap();
        assert_eq!(
            require_dictionary(fuzz_dir, "parse_sse").unwrap(),
            dict_path
        );

        let flags = build_explore_libfuzzer_flags(300, 10, 2048, Some(&dict_path)).unwrap();
        assert!(flags.contains(&"-max_total_time=300".to_owned()));
        assert!(flags.contains(&"-timeout=10".to_owned()));
        assert!(flags.contains(&"-rss_limit_mb=2048".to_owned()));
        assert!(flags.contains(&"-print_final_stats=1".to_owned()));
        assert!(flags.iter().any(|f| f.starts_with("-dict=")));
    }

    #[test]
    fn real_repo_fuzz_targets_and_dictionaries_pass_discovery() {
        let fuzz_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fuzz");
        let targets = discover_targets(&fuzz_dir).unwrap();
        assert!(!targets.is_empty());
    }

    #[test]
    fn selects_new_crash_candidates_and_partitions_minimized_artifacts() {
        let existing: BTreeSet<String> = ["crash-old".to_owned()].into_iter().collect();
        let all = vec![
            "crash-old".to_owned(),
            "crash-new-1".to_owned(),
            "oom-new-2".to_owned(),
            "timeout-skip".to_owned(),
            "minimized-from-abc".to_owned(),
            "crash-new-3".to_owned(),
            "crash-new-4".to_owned(),
        ];

        assert_eq!(
            select_tmin_candidates(&all, &existing),
            vec![
                "crash-new-1".to_owned(),
                "oom-new-2".to_owned(),
                "crash-new-3".to_owned(),
            ]
        );

        let (raw, minimized) = partition_artifacts(all);
        assert_eq!(minimized, vec!["minimized-from-abc".to_owned()]);
        assert_eq!(raw.len(), 6);
    }
}
