use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use super::{
    DEFAULT_CONCURRENCY, DEFAULT_FUZZ_DIR, TempDirGuard, copy_corpus_files, copy_seed_files,
    discover_targets, next_non_empty, path_to_str, run_cargo_fuzz_status, validate_target_name,
    verify_target_and_seeds, write_or_append_markdown,
};

const DEFAULT_OUTPUT_DIR: &str = "fuzz-coverage";
const DEFAULT_MAX_HISTORY_ENTRIES: usize = 240;
const IGNORE_FILENAME_REGEX: &str = r"(^|/)(\.cargo|rustc|fuzz)/|(^|/)(__fuzz|__bench|fuzz_harness|tests)\.rs$|_(fuzz_harness|tests)\.rs$|/(tests|__fuzz|fuzz_harness)/|_fuzz_harness/";

#[derive(Debug, Clone)]
pub(crate) struct CoverageArgs {
    pub(crate) fuzz_dir: PathBuf,
    pub(crate) targets_override: Option<Vec<String>>,
    pub(crate) corpus_roots: Vec<PathBuf>,
    pub(crate) concurrency: usize,
    pub(crate) output_dir: PathBuf,
    pub(crate) summary_md: Option<PathBuf>,
    pub(crate) history_json: Option<PathBuf>,
    pub(crate) commit_sha: Option<String>,
    pub(crate) commit_message: Option<String>,
    pub(crate) run_url: Option<String>,
    pub(crate) timestamp_ms: Option<u64>,
    pub(crate) show_help: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct CoverageMetric {
    pub(crate) count: u64,
    pub(crate) covered: u64,
    pub(crate) percent: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct FileCoverageRow {
    pub(crate) path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) html_path: Option<String>,
    pub(crate) lines: CoverageMetric,
    pub(crate) regions: CoverageMetric,
    pub(crate) functions: CoverageMetric,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct CoverageCommit {
    pub(crate) id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) message: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct FuzzCoverageHistoryEntry {
    pub(crate) date: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) commit: Option<CoverageCommit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) run_url: Option<String>,
    pub(crate) target_count: usize,
    pub(crate) total_lines: CoverageMetric,
    pub(crate) total_regions: CoverageMetric,
    pub(crate) total_functions: CoverageMetric,
    #[serde(default)]
    pub(crate) files: Vec<FileCoverageRow>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct FuzzCoverageSummary {
    pub(crate) target_count: usize,
    pub(crate) total_lines: CoverageMetric,
    pub(crate) total_regions: CoverageMetric,
    pub(crate) total_functions: CoverageMetric,
    pub(crate) files: Vec<FileCoverageRow>,
}

#[derive(Debug, Deserialize)]
struct LlvmCovExport {
    data: Vec<LlvmCovData>,
}

#[derive(Debug, Deserialize)]
struct LlvmCovData {
    files: Vec<LlvmCovFile>,
    totals: LlvmCovSummaryBlock,
}

#[derive(Debug, Deserialize)]
struct LlvmCovFile {
    filename: String,
    summary: LlvmCovSummaryBlock,
}

#[derive(Debug, Deserialize)]
struct LlvmCovSummaryBlock {
    lines: CoverageMetric,
    regions: CoverageMetric,
    functions: CoverageMetric,
}

struct LlvmTools {
    profdata: PathBuf,
    cov: PathBuf,
}

pub(crate) fn parse_coverage_args(
    mut args: impl Iterator<Item = String>,
) -> Result<CoverageArgs, String> {
    let mut fuzz_dir = PathBuf::from(DEFAULT_FUZZ_DIR);
    let mut targets_override = None;
    let mut corpus_roots = Vec::new();
    let mut concurrency = DEFAULT_CONCURRENCY;
    let mut output_dir = PathBuf::from(DEFAULT_OUTPUT_DIR);
    let mut summary_md = None;
    let mut history_json = None;
    let mut commit_sha = None;
    let mut commit_message = None;
    let mut run_url = None;
    let mut timestamp_ms = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                return Ok(CoverageArgs {
                    fuzz_dir,
                    targets_override: None,
                    corpus_roots: Vec::new(),
                    concurrency,
                    output_dir,
                    summary_md: None,
                    history_json: None,
                    commit_sha: None,
                    commit_message: None,
                    run_url: None,
                    timestamp_ms: None,
                    show_help: true,
                });
            }
            "--fuzz-dir" => fuzz_dir = PathBuf::from(next_non_empty(&mut args, &arg)?),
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
            "--corpus-root" => {
                corpus_roots.push(PathBuf::from(next_non_empty(&mut args, &arg)?));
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
            "--output-dir" => output_dir = PathBuf::from(next_non_empty(&mut args, &arg)?),
            "--summary-md" => summary_md = Some(PathBuf::from(next_non_empty(&mut args, &arg)?)),
            "--history-json" => {
                history_json = Some(PathBuf::from(next_non_empty(&mut args, &arg)?));
            }
            "--commit-sha" => {
                let value = args
                    .next()
                    .ok_or_else(|| "flag `--commit-sha` requires a value".to_owned())?;
                let trimmed = value.trim();
                if !trimmed.is_empty() {
                    commit_sha = Some(trimmed.to_owned());
                }
            }
            "--commit-message" => {
                let value = args
                    .next()
                    .ok_or_else(|| "flag `--commit-message` requires a value".to_owned())?;
                let first_line = value.lines().next().unwrap_or("").trim();
                if !first_line.is_empty() {
                    commit_message = Some(first_line.to_owned());
                }
            }
            "--run-url" => {
                let value = args
                    .next()
                    .ok_or_else(|| "flag `--run-url` requires a value".to_owned())?;
                let trimmed = value.trim();
                if !trimmed.is_empty() {
                    run_url = Some(trimmed.to_owned());
                }
            }
            "--timestamp-ms" => {
                let raw = next_non_empty(&mut args, &arg)?;
                let parsed = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid `--timestamp-ms` value `{raw}`"))?;
                timestamp_ms = Some(parsed);
            }
            other => {
                return Err(format!(
                    "unknown argument `{other}` for `fuzz coverage` (run `--help` for usage)"
                ));
            }
        }
    }

    Ok(CoverageArgs {
        fuzz_dir,
        targets_override,
        corpus_roots,
        concurrency,
        output_dir,
        summary_md,
        history_json,
        commit_sha,
        commit_message,
        run_url,
        timestamp_ms,
        show_help: false,
    })
}

fn run_single_target_coverage(
    cli: &CoverageArgs,
    host_triple: &str,
    target: &str,
) -> Result<(String, PathBuf, PathBuf), String> {
    let seeds_dir = verify_target_and_seeds(&cli.fuzz_dir, target)?;
    let combined = TempDirGuard::create(&format!("cov-{target}"))?;
    copy_seed_files(&seeds_dir, combined.path())?;
    for root in &cli.corpus_roots {
        let cached = root.join(target);
        if cached.is_dir() {
            copy_corpus_files(&cached, combined.path())?;
        }
    }

    eprintln!("[coverage] running {target}");
    let corpus_arg = path_to_str(combined.path())?;
    run_cargo_fuzz_status(
        &cli.fuzz_dir,
        &["coverage", "--fuzz-dir"],
        &[target, corpus_arg],
    )?;

    let profdata = cli
        .fuzz_dir
        .join("coverage")
        .join(target)
        .join("coverage.profdata");
    if !profdata.is_file() {
        return Err(format!(
            "expected coverage profdata `{}` was not produced for `{target}`",
            profdata.display()
        ));
    }

    let binary = resolve_coverage_binary(&cli.fuzz_dir, host_triple, target)?;
    Ok((target.to_owned(), profdata, binary))
}

pub(crate) fn run_coverage(cli: CoverageArgs) -> Result<(), String> {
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
        requested.clone()
    } else {
        all_targets
    };

    let tools = locate_nightly_llvm_tools()?;
    let host_triple = detect_nightly_host_triple()?;

    fs::create_dir_all(&cli.output_dir)
        .map_err(|err| format!("failed to create `{}`: {err}", cli.output_dir.display()))?;

    let mut results: Vec<(String, PathBuf, PathBuf)> = Vec::with_capacity(selected.len());
    if let Some((first, rest)) = selected.split_first() {
        // Warm up shared workspace crates with coverage instrumentation once
        // before spawning concurrent workers.
        results.push(run_single_target_coverage(&cli, &host_triple, first)?);

        if !rest.is_empty() {
            let worker_count = cli.concurrency.min(rest.len());
            let queue = Mutex::new(rest.iter());
            let collected = Mutex::new(Vec::with_capacity(rest.len()));
            let first_err: Mutex<Option<String>> = Mutex::new(None);

            std::thread::scope(|scope| {
                for _ in 0..worker_count {
                    scope.spawn(|| {
                        loop {
                            if first_err
                                .lock()
                                .expect("coverage error mutex poisoned")
                                .is_some()
                            {
                                break;
                            }
                            let next_target = {
                                let mut guard =
                                    queue.lock().expect("coverage queue mutex poisoned");
                                guard.next()
                            };
                            let Some(target) = next_target else {
                                break;
                            };
                            match run_single_target_coverage(&cli, &host_triple, target) {
                                Ok(item) => {
                                    collected
                                        .lock()
                                        .expect("coverage results mutex poisoned")
                                        .push(item);
                                }
                                Err(err) => {
                                    let mut err_guard =
                                        first_err.lock().expect("coverage error mutex poisoned");
                                    if err_guard.is_none() {
                                        *err_guard = Some(err);
                                    }
                                    break;
                                }
                            }
                        }
                    });
                }
            });

            if let Some(err) = first_err
                .into_inner()
                .expect("coverage error mutex poisoned")
            {
                return Err(err);
            }
            results.extend(
                collected
                    .into_inner()
                    .expect("coverage results mutex poisoned"),
            );
        }
    }

    results.sort_by(|a, b| a.0.cmp(&b.0));
    let profdata_files: Vec<PathBuf> = results.iter().map(|(_, p, _)| p.clone()).collect();
    let object_binaries: Vec<PathBuf> = results.iter().map(|(_, _, b)| b.clone()).collect();

    let merged_profdata = cli.output_dir.join("merged.profdata");
    merge_profdata(&tools.profdata, &profdata_files, &merged_profdata)?;

    let export_json = export_llvm_cov_summary(&tools.cov, &merged_profdata, &object_binaries)?;
    let mut summary = parse_llvm_cov_summary(&export_json, selected.len())?;

    let html_dir = cli.output_dir.join("html");
    render_llvm_cov_html(&tools.cov, &merged_profdata, &object_binaries, &html_dir)?;
    prune_missing_html_paths(&mut summary.files, &html_dir);

    let summary_json_path = cli.output_dir.join("summary.json");
    let serialized = serde_json::to_string_pretty(&summary)
        .map_err(|err| format!("failed to serialize fuzz coverage summary: {err}"))?;
    fs::write(&summary_json_path, serialized)
        .map_err(|err| format!("failed to write `{}`: {err}", summary_json_path.display()))?;

    if let Some(ref history_path) = cli.history_json {
        let entry = build_history_entry(&summary, &cli);
        update_coverage_history(history_path, entry, DEFAULT_MAX_HISTORY_ENTRIES)?;
    }

    let markdown = render_coverage_markdown(&summary);
    if let Some(ref summary_md) = cli.summary_md {
        write_or_append_markdown(summary_md, &markdown)?;
    } else {
        print!("{markdown}");
    }

    Ok(())
}

fn resolve_coverage_binary(
    fuzz_dir: &Path,
    host_triple: &str,
    target: &str,
) -> Result<PathBuf, String> {
    let mut target_roots = Vec::new();
    if let Some(cargo_target_dir) = std::env::var_os("CARGO_TARGET_DIR")
        && !cargo_target_dir.is_empty()
    {
        target_roots.push(PathBuf::from(cargo_target_dir));
    }
    let workspace_root = fuzz_dir
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    target_roots.push(workspace_root.join("target"));
    target_roots.push(fuzz_dir.join("target"));

    let mut candidates = Vec::new();
    for root in target_roots {
        candidates.push(
            root.join(host_triple)
                .join("coverage")
                .join(host_triple)
                .join("release")
                .join(target),
        );
        candidates.push(
            root.join("coverage")
                .join(host_triple)
                .join("release")
                .join(target),
        );
    }

    for candidate in &candidates {
        if candidate.is_file() {
            return Ok(candidate.clone());
        }
    }
    Err(format!(
        "expected coverage binary for `{target}` not found (checked: {})",
        candidates
            .iter()
            .map(|p| format!("`{}`", p.display()))
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

fn locate_nightly_llvm_tools() -> Result<LlvmTools, String> {
    let output = Command::new("rustc")
        .args(["+nightly", "--print", "target-libdir"])
        .output()
        .map_err(|err| format!("failed to invoke `rustc +nightly --print target-libdir`: {err}"))?;
    if !output.status.success() {
        return Err(format!(
            "`rustc +nightly --print target-libdir` exited with {}",
            output.status
        ));
    }
    let libdir = PathBuf::from(String::from_utf8_lossy(&output.stdout).trim());
    let bin_dir = libdir
        .parent()
        .map(|parent| parent.join("bin"))
        .ok_or_else(|| format!("unexpected rustc target-libdir `{}`", libdir.display()))?;

    let profdata = bin_dir.join("llvm-profdata");
    let cov = bin_dir.join("llvm-cov");
    if !profdata.is_file() || !cov.is_file() {
        return Err(format!(
            "nightly LLVM tools not found in `{}` (install with `rustup component add llvm-tools-preview --toolchain nightly`)",
            bin_dir.display()
        ));
    }
    Ok(LlvmTools { profdata, cov })
}

fn detect_nightly_host_triple() -> Result<String, String> {
    let output = Command::new("rustc")
        .args(["+nightly", "-vV"])
        .output()
        .map_err(|err| format!("failed to invoke `rustc +nightly -vV`: {err}"))?;
    if !output.status.success() {
        return Err(format!(
            "`rustc +nightly -vV` exited with {}",
            output.status
        ));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_rustc_host_triple(&stdout)
        .ok_or_else(|| "failed to parse `host:` triple from `rustc +nightly -vV`".to_owned())
}

fn parse_rustc_host_triple(rustc_vv: &str) -> Option<String> {
    rustc_vv
        .lines()
        .find_map(|line| line.strip_prefix("host:"))
        .map(|triple| triple.trim().to_owned())
        .filter(|triple| !triple.is_empty())
}

fn merge_profdata(
    llvm_profdata: &Path,
    inputs: &[PathBuf],
    output_file: &Path,
) -> Result<(), String> {
    let mut cmd = Command::new(llvm_profdata);
    cmd.args(["merge", "-sparse"]);
    for input in inputs {
        cmd.arg(input);
    }
    cmd.arg("-o").arg(output_file);
    let output = cmd
        .output()
        .map_err(|err| format!("failed to run `{}`: {err}", llvm_profdata.display()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "`llvm-profdata merge` exited with {}: {}",
            output.status,
            stderr.trim()
        ));
    }
    Ok(())
}

fn export_llvm_cov_summary(
    llvm_cov: &Path,
    profdata: &Path,
    binaries: &[PathBuf],
) -> Result<String, String> {
    let Some((first, rest)) = binaries.split_first() else {
        return Err("no coverage binaries to export".to_owned());
    };
    let mut cmd = Command::new(llvm_cov);
    cmd.args(["export", "--summary-only"])
        .arg(format!("--instr-profile={}", path_to_str(profdata)?))
        .arg(format!("--ignore-filename-regex={IGNORE_FILENAME_REGEX}"))
        .arg(first);
    for bin in rest {
        cmd.arg("--object").arg(bin);
    }
    let output = cmd
        .output()
        .map_err(|err| format!("failed to run `{}`: {err}", llvm_cov.display()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "`llvm-cov export` exited with {}: {}",
            output.status,
            stderr.trim()
        ));
    }
    String::from_utf8(output.stdout)
        .map_err(|err| format!("`llvm-cov export` emitted non-UTF-8 output: {err}"))
}

fn render_llvm_cov_html(
    llvm_cov: &Path,
    profdata: &Path,
    binaries: &[PathBuf],
    html_dir: &Path,
) -> Result<(), String> {
    let Some((first, rest)) = binaries.split_first() else {
        return Err("no coverage binaries to render".to_owned());
    };
    if html_dir.exists() {
        fs::remove_dir_all(html_dir)
            .map_err(|err| format!("failed to clear `{}`: {err}", html_dir.display()))?;
    }
    fs::create_dir_all(html_dir)
        .map_err(|err| format!("failed to create `{}`: {err}", html_dir.display()))?;

    let mut cmd = Command::new(llvm_cov);
    cmd.args(["show", "--format=html"])
        .arg(format!("--instr-profile={}", path_to_str(profdata)?))
        .arg(format!("--output-dir={}", path_to_str(html_dir)?))
        .arg(format!("--ignore-filename-regex={IGNORE_FILENAME_REGEX}"))
        .arg(first);
    for bin in rest {
        cmd.arg("--object").arg(bin);
    }
    let output = cmd
        .output()
        .map_err(|err| format!("failed to run `{}`: {err}", llvm_cov.display()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "`llvm-cov show` exited with {}: {}",
            output.status,
            stderr.trim()
        ));
    }
    Ok(())
}

fn normalize_workspace_source_path(filename: &str) -> Option<String> {
    let normalized = filename.replace('\\', "/");
    let idx = normalized.find("crates/")?;
    let rel = &normalized[idx..];
    if rel.contains("/tests/")
        || rel.contains("/__fuzz/")
        || rel.contains("/fuzz_harness/")
        || rel.contains("_fuzz_harness/")
        || rel.ends_with("/tests.rs")
        || rel.ends_with("_tests.rs")
        || rel.ends_with("/__fuzz.rs")
        || rel.ends_with("/__bench.rs")
        || rel.ends_with("/fuzz_harness.rs")
        || rel.ends_with("_fuzz_harness.rs")
    {
        return None;
    }
    Some(rel.to_owned())
}

fn llvm_html_report_path(filename: &str) -> Option<String> {
    let normalized = filename.replace('\\', "/");
    let trimmed = normalized.trim_start_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    Some(format!("coverage/{trimmed}.html"))
}

fn prune_missing_html_paths(files: &mut [FileCoverageRow], html_dir: &Path) {
    for row in files {
        if let Some(ref rel) = row.html_path
            && !html_dir.join(rel).is_file()
        {
            row.html_path = None;
        }
    }
}

fn current_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn build_history_entry(
    summary: &FuzzCoverageSummary,
    cli: &CoverageArgs,
) -> FuzzCoverageHistoryEntry {
    let commit = cli.commit_sha.as_ref().map(|id| CoverageCommit {
        id: id.clone(),
        message: cli.commit_message.clone().unwrap_or_default(),
    });
    FuzzCoverageHistoryEntry {
        date: cli.timestamp_ms.unwrap_or_else(current_epoch_ms),
        commit,
        run_url: cli.run_url.clone(),
        target_count: summary.target_count,
        total_lines: summary.total_lines.clone(),
        total_regions: summary.total_regions.clone(),
        total_functions: summary.total_functions.clone(),
        files: summary.files.clone(),
    }
}

fn update_coverage_history(
    history_path: &Path,
    entry: FuzzCoverageHistoryEntry,
    max_entries: usize,
) -> Result<Vec<FuzzCoverageHistoryEntry>, String> {
    let mut entries = if history_path.is_file() {
        let raw = fs::read_to_string(history_path)
            .map_err(|err| format!("failed to read `{}`: {err}", history_path.display()))?;
        if raw.trim().is_empty() {
            Vec::new()
        } else {
            serde_json::from_str::<Vec<FuzzCoverageHistoryEntry>>(&raw).map_err(|err| {
                format!(
                    "failed to parse fuzz coverage history `{}`: {err}",
                    history_path.display()
                )
            })?
        }
    } else {
        Vec::new()
    };

    if let Some(existing) = entries.iter_mut().find(|candidate| {
        if let (Some(a), Some(b)) = (&candidate.run_url, &entry.run_url) {
            return a == b;
        }
        candidate.date == entry.date
            && candidate.commit.as_ref().map(|c| c.id.as_str())
                == entry.commit.as_ref().map(|c| c.id.as_str())
    }) {
        *existing = entry;
    } else {
        entries.push(entry);
    }

    entries.sort_by_key(|item| item.date);
    if max_entries > 0 && entries.len() > max_entries {
        let drop_count = entries.len() - max_entries;
        entries.drain(0..drop_count);
    }

    if let Some(parent) = history_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create `{}`: {err}", parent.display()))?;
    }

    let serialized = serde_json::to_string(&entries)
        .map_err(|err| format!("failed to serialize fuzz coverage history: {err}"))?;
    fs::write(history_path, serialized)
        .map_err(|err| format!("failed to write `{}`: {err}", history_path.display()))?;

    Ok(entries)
}

fn parse_llvm_cov_summary(
    json_str: &str,
    target_count: usize,
) -> Result<FuzzCoverageSummary, String> {
    let parsed: LlvmCovExport = serde_json::from_str(json_str)
        .map_err(|err| format!("failed to parse `llvm-cov export` JSON: {err}"))?;
    let Some(first) = parsed.data.into_iter().next() else {
        return Err("`llvm-cov export` JSON contained no data entries".to_owned());
    };

    let mut files: Vec<FileCoverageRow> = first
        .files
        .into_iter()
        .filter_map(|file| {
            let rel = normalize_workspace_source_path(&file.filename)?;
            if file.summary.lines.covered == 0 {
                return None;
            }
            Some(FileCoverageRow {
                path: rel,
                html_path: llvm_html_report_path(&file.filename),
                lines: file.summary.lines,
                regions: file.summary.regions,
                functions: file.summary.functions,
            })
        })
        .collect();
    files.sort_by(|a, b| a.path.cmp(&b.path));

    Ok(FuzzCoverageSummary {
        target_count,
        total_lines: first.totals.lines,
        total_regions: first.totals.regions,
        total_functions: first.totals.functions,
        files,
    })
}

fn render_coverage_markdown(summary: &FuzzCoverageSummary) -> String {
    let mut md = String::new();
    md.push_str("## Fuzz Coverage Summary\n\n");
    md.push_str(&format!(
        "- **Targets measured**: {}\n",
        summary.target_count
    ));
    md.push_str(&format!(
        "- **Lines**: {:.1}% ({}/{})\n",
        summary.total_lines.percent, summary.total_lines.covered, summary.total_lines.count
    ));
    md.push_str(&format!(
        "- **Regions**: {:.1}% ({}/{})\n",
        summary.total_regions.percent, summary.total_regions.covered, summary.total_regions.count
    ));
    md.push_str(&format!(
        "- **Functions**: {:.1}% ({}/{})\n\n",
        summary.total_functions.percent,
        summary.total_functions.covered,
        summary.total_functions.count
    ));

    if summary.files.is_empty() {
        md.push_str("_No covered workspace source files reported._\n");
        return md;
    }

    md.push_str("| File | Lines | Regions | Functions |\n");
    md.push_str("| --- | ---: | ---: | ---: |\n");
    for file in &summary.files {
        md.push_str(&format!(
            "| `{}` | {:.1}% ({}/{}) | {:.1}% ({}/{}) | {:.1}% ({}/{}) |\n",
            file.path,
            file.lines.percent,
            file.lines.covered,
            file.lines.count,
            file.regions.percent,
            file.regions.covered,
            file.regions.count,
            file.functions.percent,
            file.functions.covered,
            file.functions.count,
        ));
    }

    md
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_coverage_args_and_rustc_host_triple() {
        let parsed = parse_coverage_args(
            [
                "--targets",
                "parse_sse, parse_connect_handshake",
                "--corpus-root",
                "fuzz/corpus-shards/0",
                "--corpus-root",
                "fuzz/corpus-shards/1",
                "--concurrency",
                "3",
                "--output-dir",
                "out/cov",
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .unwrap();
        assert_eq!(
            parsed.targets_override,
            Some(vec![
                "parse_sse".to_owned(),
                "parse_connect_handshake".to_owned()
            ])
        );
        assert_eq!(
            parsed.corpus_roots,
            vec![
                PathBuf::from("fuzz/corpus-shards/0"),
                PathBuf::from("fuzz/corpus-shards/1"),
            ]
        );
        assert_eq!(parsed.concurrency, 3);
        assert_eq!(parsed.output_dir, Path::new("out/cov"));

        assert!(
            parse_coverage_args(["--concurrency", "0"].into_iter().map(str::to_owned)).is_err()
        );

        let vv = "\
rustc 1.98.0-nightly (abcdef 2026-12-01)
binary: rustc
commit-hash: abcdef
host: x86_64-unknown-linux-gnu
release: 1.98.0-nightly
";
        assert_eq!(
            parse_rustc_host_triple(vv).as_deref(),
            Some("x86_64-unknown-linux-gnu")
        );
    }

    #[test]
    fn parses_llvm_cov_summary_and_renders_markdown() {
        let json = r#"{
          "data": [{
            "files": [
              {
                "filename": "/home/runner/work/aioduct/aioduct/crates/aioduct/src/sse/mod.rs",
                "summary": {
                  "lines": {"count": 100, "covered": 88, "percent": 88.0},
                  "regions": {"count": 150, "covered": 120, "percent": 80.0},
                  "functions": {"count": 10, "covered": 9, "percent": 90.0}
                }
              },
              {
                "filename": "/home/runner/work/aioduct/aioduct/crates/aioduct/src/client/mod.rs",
                "summary": {
                  "lines": {"count": 500, "covered": 0, "percent": 0.0},
                  "regions": {"count": 800, "covered": 0, "percent": 0.0},
                  "functions": {"count": 40, "covered": 0, "percent": 0.0}
                }
              }
            ],
            "totals": {
              "lines": {"count": 600, "covered": 88, "percent": 14.67},
              "regions": {"count": 950, "covered": 120, "percent": 12.63},
              "functions": {"count": 50, "covered": 9, "percent": 18.0}
            }
          }]
        }"#;

        let summary = parse_llvm_cov_summary(json, 1).unwrap();
        assert_eq!(summary.files.len(), 1);
        assert_eq!(summary.files[0].path, "crates/aioduct/src/sse/mod.rs");
        assert_eq!(
            summary.files[0].html_path.as_deref(),
            Some("coverage/home/runner/work/aioduct/aioduct/crates/aioduct/src/sse/mod.rs.html")
        );

        let md = render_coverage_markdown(&summary);
        assert!(md.contains("## Fuzz Coverage Summary"));
        assert!(md.contains("| `crates/aioduct/src/sse/mod.rs` | 88.0% (88/100) |"));
        assert!(!md.contains("client/mod.rs"));

        // Harness, bench, and test scaffolding files are excluded from production summaries.
        for excluded in [
            "/repo/crates/aioduct/src/__fuzz.rs",
            "/repo/crates/aioduct/src/__fuzz/support.rs",
            "/repo/crates/aioduct/src/__bench.rs",
            "/repo/crates/aioduct/src/h2_transport/fuzz_harness.rs",
            "/repo/crates/aioduct/src/dns/machine/fuzz_harness/exchange.rs",
            "/repo/crates/aioduct/src/dns/machine/dnssec_fuzz_harness/sub.rs",
            "/repo/crates/aioduct/src/client/flow_fuzz_harness.rs",
            "/repo/crates/aioduct/src/h2_transport/tests.rs",
            "/repo/crates/aioduct/src/client/foo_tests.rs",
            "/repo/crates/aioduct/tests/integration.rs",
        ] {
            assert_eq!(
                normalize_workspace_source_path(excluded),
                None,
                "expected `{excluded}` to be excluded"
            );
        }
        assert_eq!(
            normalize_workspace_source_path("/repo/crates/aioduct/src/h2_transport/driver.rs")
                .as_deref(),
            Some("crates/aioduct/src/h2_transport/driver.rs")
        );
    }

    #[test]
    fn updates_deduplicates_sorts_and_caps_coverage_history() {
        let guard = TempDirGuard::create("cov-history").unwrap();
        let history_path = guard.path().join("nested/coverage-data.json");

        let make_entry = |date: u64, sha: &str, url: &str, pct: f64| FuzzCoverageHistoryEntry {
            date,
            commit: Some(CoverageCommit {
                id: sha.to_owned(),
                message: format!("commit {sha}"),
            }),
            run_url: Some(url.to_owned()),
            target_count: 51,
            total_lines: CoverageMetric {
                count: 100,
                covered: pct as u64,
                percent: pct,
            },
            total_regions: CoverageMetric {
                count: 100,
                covered: pct as u64,
                percent: pct,
            },
            total_functions: CoverageMetric {
                count: 10,
                covered: 5,
                percent: 50.0,
            },
            files: vec![],
        };

        let first = update_coverage_history(
            &history_path,
            make_entry(2000, "bbb", "https://example.com/runs/2", 42.0),
            2,
        )
        .unwrap();
        assert_eq!(first.len(), 1);

        // Older entry is inserted in sorted order.
        let second = update_coverage_history(
            &history_path,
            make_entry(1000, "aaa", "https://example.com/runs/1", 35.0),
            2,
        )
        .unwrap();
        assert_eq!(second.len(), 2);
        assert_eq!(second[0].date, 1000);
        assert_eq!(second[1].date, 2000);

        // Same run_url updates in place without duplicating.
        let deduped = update_coverage_history(
            &history_path,
            make_entry(2000, "bbb", "https://example.com/runs/2", 46.0),
            2,
        )
        .unwrap();
        assert_eq!(deduped.len(), 2);
        assert_eq!(deduped[1].total_lines.percent, 46.0);

        // Capping drops the oldest entry.
        let capped = update_coverage_history(
            &history_path,
            make_entry(3000, "ccc", "https://example.com/runs/3", 48.0),
            2,
        )
        .unwrap();
        assert_eq!(capped.len(), 2);
        assert_eq!(capped[0].date, 2000);
        assert_eq!(capped[1].date, 3000);
    }

    #[test]
    fn prunes_missing_html_paths_and_parses_history_flags() {
        let parsed = parse_coverage_args(
            [
                "--history-json",
                "fuzz-coverage-history/coverage-data.json",
                "--commit-sha",
                "e207fb75d",
                "--commit-message",
                "subject line\n\nbody line",
                "--run-url",
                "https://github.com/adamcavendish/aioduct/actions/runs/50299230641",
                "--timestamp-ms",
                "1797600000000",
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .unwrap();
        assert_eq!(
            parsed.history_json.as_deref(),
            Some(Path::new("fuzz-coverage-history/coverage-data.json"))
        );
        assert_eq!(parsed.commit_sha.as_deref(), Some("e207fb75d"));
        assert_eq!(parsed.commit_message.as_deref(), Some("subject line"));
        assert_eq!(parsed.timestamp_ms, Some(1_797_600_000_000));

        let guard = TempDirGuard::create("cov-prune-html").unwrap();
        let present = guard.path().join("coverage/a.rs.html");
        fs::create_dir_all(present.parent().unwrap()).unwrap();
        fs::write(&present, "<html/>").unwrap();
        let metric = CoverageMetric {
            count: 10,
            covered: 5,
            percent: 50.0,
        };
        let mut rows = vec![
            FileCoverageRow {
                path: "crates/aioduct/src/a.rs".to_owned(),
                html_path: Some("coverage/a.rs.html".to_owned()),
                lines: metric.clone(),
                regions: metric.clone(),
                functions: metric.clone(),
            },
            FileCoverageRow {
                path: "crates/aioduct/src/b.rs".to_owned(),
                html_path: Some("coverage/b.rs.html".to_owned()),
                lines: metric.clone(),
                regions: metric.clone(),
                functions: metric,
            },
        ];
        prune_missing_html_paths(&mut rows, guard.path());
        assert_eq!(rows[0].html_path.as_deref(), Some("coverage/a.rs.html"));
        assert_eq!(rows[1].html_path, None);
    }

    #[test]
    fn resolves_coverage_binary_from_workspace_root_target_dir() {
        let guard = TempDirGuard::create("cov-bin-path").unwrap();
        let fuzz_dir = guard.path().join("fuzz");
        fs::create_dir_all(&fuzz_dir).unwrap();
        let bin = guard.path().join(
            "target/x86_64-unknown-linux-gnu/coverage/x86_64-unknown-linux-gnu/release/parse_sse",
        );
        fs::create_dir_all(bin.parent().unwrap()).unwrap();
        fs::write(&bin, b"elf").unwrap();

        assert_eq!(
            resolve_coverage_binary(&fuzz_dir, "x86_64-unknown-linux-gnu", "parse_sse").unwrap(),
            bin
        );
    }
}
