use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use super::{
    DEFAULT_FUZZ_DIR, TempDirGuard, copy_corpus_files, copy_seed_files, discover_targets,
    next_non_empty, path_to_str, run_cargo_fuzz_status, validate_target_name,
    verify_target_and_seeds, write_or_append_markdown,
};

const DEFAULT_OUTPUT_DIR: &str = "fuzz-coverage";
const IGNORE_FILENAME_REGEX: &str = r"(^|/)(\.cargo|rustc|fuzz)/";

#[derive(Debug, Clone)]
pub(crate) struct CoverageArgs {
    pub(crate) fuzz_dir: PathBuf,
    pub(crate) targets_override: Option<Vec<String>>,
    pub(crate) corpus_root: Option<PathBuf>,
    pub(crate) output_dir: PathBuf,
    pub(crate) summary_md: Option<PathBuf>,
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
    pub(crate) lines: CoverageMetric,
    pub(crate) regions: CoverageMetric,
    pub(crate) functions: CoverageMetric,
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
    let mut corpus_root = None;
    let mut output_dir = PathBuf::from(DEFAULT_OUTPUT_DIR);
    let mut summary_md = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                return Ok(CoverageArgs {
                    fuzz_dir,
                    targets_override: None,
                    corpus_root: None,
                    output_dir,
                    summary_md: None,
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
                corpus_root = Some(PathBuf::from(next_non_empty(&mut args, &arg)?));
            }
            "--output-dir" => output_dir = PathBuf::from(next_non_empty(&mut args, &arg)?),
            "--summary-md" => summary_md = Some(PathBuf::from(next_non_empty(&mut args, &arg)?)),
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
        corpus_root,
        output_dir,
        summary_md,
        show_help: false,
    })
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

    let mut profdata_files = Vec::with_capacity(selected.len());
    let mut object_binaries = Vec::with_capacity(selected.len());

    for target in &selected {
        let seeds_dir = verify_target_and_seeds(&cli.fuzz_dir, target)?;
        let combined = TempDirGuard::create(&format!("cov-{target}"))?;
        copy_seed_files(&seeds_dir, combined.path())?;
        if let Some(ref root) = cli.corpus_root {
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
            &[target.as_str(), corpus_arg],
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
        profdata_files.push(profdata);

        let binary = resolve_coverage_binary(&cli.fuzz_dir, &host_triple, target)?;
        object_binaries.push(binary);
    }

    let merged_profdata = cli.output_dir.join("merged.profdata");
    merge_profdata(&tools.profdata, &profdata_files, &merged_profdata)?;

    let export_json = export_llvm_cov_summary(&tools.cov, &merged_profdata, &object_binaries)?;
    let summary = parse_llvm_cov_summary(&export_json, selected.len())?;

    let summary_json_path = cli.output_dir.join("summary.json");
    let serialized = serde_json::to_string_pretty(&summary)
        .map_err(|err| format!("failed to serialize fuzz coverage summary: {err}"))?;
    fs::write(&summary_json_path, serialized)
        .map_err(|err| format!("failed to write `{}`: {err}", summary_json_path.display()))?;

    let html_dir = cli.output_dir.join("html");
    render_llvm_cov_html(&tools.cov, &merged_profdata, &object_binaries, &html_dir)?;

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
    if rel.contains("/tests/") || rel.ends_with("_tests.rs") {
        return None;
    }
    Some(rel.to_owned())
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
                "fuzz/corpus",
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
            parsed.corpus_root.as_deref(),
            Some(Path::new("fuzz/corpus"))
        );
        assert_eq!(parsed.output_dir, Path::new("out/cov"));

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

        let md = render_coverage_markdown(&summary);
        assert!(md.contains("## Fuzz Coverage Summary"));
        assert!(md.contains("| `crates/aioduct/src/sse/mod.rs` | 88.0% (88/100) |"));
        assert!(!md.contains("client/mod.rs"));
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
