use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LibFuzzerStats {
    pub(crate) executed_units: Option<u64>,
    pub(crate) exec_per_sec: Option<u64>,
    pub(crate) cov: Option<u64>,
    pub(crate) ft: Option<u64>,
    pub(crate) peak_rss_mb: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FuzzTargetReport {
    pub(crate) target: String,
    pub(crate) passed: bool,
    pub(crate) duration_secs: u64,
    pub(crate) stats: LibFuzzerStats,
    pub(crate) corpus_files: Option<usize>,
    pub(crate) corpus_bytes: Option<u64>,
    pub(crate) used_dictionary: bool,
    pub(crate) crash_artifacts: Vec<String>,
    #[serde(default)]
    pub(crate) minimized_artifacts: Vec<String>,
    pub(crate) error_excerpt: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ShardReport {
    pub(crate) shard_index: usize,
    pub(crate) shard_total: usize,
    pub(crate) max_total_time: u64,
    pub(crate) targets: Vec<FuzzTargetReport>,
}

/// Parses final coverage, throughput, execution count, and RSS counters emitted
/// by libFuzzer on stderr (with `-print_final_stats=1`).
pub(crate) fn parse_libfuzzer_stats(stderr: &str) -> LibFuzzerStats {
    let mut stats = LibFuzzerStats::default();

    for line in stderr.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("stat::number_of_executed_units:") {
            stats.executed_units = parse_u64_token(val);
        } else if let Some(val) = trimmed.strip_prefix("stat::average_exec_per_sec:") {
            stats.exec_per_sec = parse_u64_token(val);
        } else if let Some(val) = trimmed.strip_prefix("stat::peak_rss_mb:") {
            stats.peak_rss_mb = parse_u64_token(val);
        } else if let Some(rest) = trimmed.strip_prefix("Done ")
            && stats.executed_units.is_none()
        {
            stats.executed_units = parse_u64_token(rest);
        }

        if let Some(cov) = extract_metric_u64(trimmed, "cov:") {
            stats.cov = Some(cov);
        }
        if let Some(ft) = extract_metric_u64(trimmed, "ft:") {
            stats.ft = Some(ft);
        }
        if stats.exec_per_sec.is_none()
            && let Some(execs) = extract_metric_u64(trimmed, "exec/s:")
        {
            stats.exec_per_sec = Some(execs);
        }
    }

    stats
}

/// Extracts a concise failure diagnostic snippet from libFuzzer stderr.
pub(crate) fn extract_error_excerpt(stderr: &str) -> Option<String> {
    let lines: Vec<&str> = stderr.lines().collect();
    if lines.is_empty() {
        return None;
    }

    let interesting_idx = lines.iter().position(|line| {
        line.contains("panicked at")
            || line.contains("ERROR: libFuzzer:")
            || line.contains("ERROR: AddressSanitizer:")
            || line.contains("SUMMARY:")
            || line.contains("Test unit written to")
    });

    let slice = match interesting_idx {
        Some(idx) => {
            let end = (idx + 12).min(lines.len());
            &lines[idx..end]
        }
        None => {
            let start = lines.len().saturating_sub(12);
            &lines[start..]
        }
    };

    let excerpt = slice
        .iter()
        .map(|line| line.trim_end())
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    if excerpt.is_empty() {
        None
    } else {
        Some(excerpt)
    }
}

pub(crate) fn load_shard_reports(reports_dir: &Path) -> Result<Vec<ShardReport>, String> {
    if !reports_dir.is_dir() {
        return Err(format!(
            "reports directory `{}` does not exist",
            reports_dir.display()
        ));
    }

    let mut json_files = Vec::new();
    collect_json_files(reports_dir, &mut json_files)?;
    json_files.sort();

    let mut reports = Vec::with_capacity(json_files.len());
    for path in json_files {
        let raw = fs::read_to_string(&path)
            .map_err(|err| format!("failed to read `{}`: {err}", path.display()))?;
        let report: ShardReport = serde_json::from_str(&raw)
            .map_err(|err| format!("failed to parse `{}` as ShardReport: {err}", path.display()))?;
        reports.push(report);
    }

    Ok(reports)
}

fn collect_json_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) -> Result<(), String> {
    let entries =
        fs::read_dir(dir).map_err(|err| format!("failed to read `{}`: {err}", dir.display()))?;
    for entry in entries {
        let entry =
            entry.map_err(|err| format!("failed to read entry in `{}`: {err}", dir.display()))?;
        let path = entry.path();
        if path.is_dir() {
            collect_json_files(&path, out)?;
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("json") {
            out.push(path);
        }
    }
    Ok(())
}

pub(crate) fn render_summary_markdown(
    targets: &[FuzzTargetReport],
    heading: &str,
    run_url: Option<&str>,
) -> String {
    let total = targets.len();
    let passed = targets.iter().filter(|t| t.passed).count();
    let failed = total - passed;

    let mut md = String::new();
    md.push_str(&format!("## {heading}\n\n"));
    if let Some(url) = run_url {
        md.push_str(&format!(
            "- **Result**: {passed}/{total} passed, {failed} failed ([workflow run]({url}))\n\n"
        ));
    } else {
        md.push_str(&format!(
            "- **Result**: {passed}/{total} passed, {failed} failed\n\n"
        ));
    }

    if targets.is_empty() {
        md.push_str("_No targets executed in this shard._\n");
        return md;
    }

    md.push_str(
        "| Target | Status | Runs | exec/s | Cov | Features | Corpus | Dict | Time | Artifacts |\n",
    );
    md.push_str("| --- | --- | ---: | ---: | ---: | ---: | ---: | :---: | ---: | --- |\n");

    for report in targets {
        let status = if report.passed { "PASS" } else { "FAIL" };
        let runs = fmt_opt_u64(report.stats.executed_units);
        let exec_s = fmt_opt_u64(report.stats.exec_per_sec);
        let cov = fmt_opt_u64(report.stats.cov);
        let ft = fmt_opt_u64(report.stats.ft);
        let corpus = match (report.corpus_files, report.corpus_bytes) {
            (Some(files), Some(bytes)) => format!("{files} ({})", fmt_bytes(bytes)),
            _ => "-".to_owned(),
        };
        let dict = if report.used_dictionary { "yes" } else { "-" };
        let all_artifacts: Vec<&str> = report
            .minimized_artifacts
            .iter()
            .chain(report.crash_artifacts.iter())
            .map(String::as_str)
            .collect();
        let artifacts = if all_artifacts.is_empty() {
            "-".to_owned()
        } else {
            all_artifacts
                .into_iter()
                .map(|name| format!("`{name}`"))
                .collect::<Vec<_>>()
                .join(", ")
        };

        md.push_str(&format!(
            "| `{}` | {} | {} | {} | {} | {} | {} | {} | {}s | {} |\n",
            report.target,
            status,
            runs,
            exec_s,
            cov,
            ft,
            corpus,
            dict,
            report.duration_secs,
            artifacts
        ));
    }

    let warnings: Vec<String> = targets
        .iter()
        .filter(|t| t.passed)
        .filter_map(|t| {
            if t.stats.cov == Some(0) {
                Some(format!(
                    "- `{}` reported `cov: 0` (check instrumentation or seed reachability)",
                    t.target
                ))
            } else if t.duration_secs >= 10 && t.stats.exec_per_sec.is_some_and(|v| v < 10) {
                Some(format!(
                    "- `{}` ran at very low throughput (`exec/s: {}` over {}s)",
                    t.target,
                    t.stats.exec_per_sec.unwrap_or(0),
                    t.duration_secs
                ))
            } else {
                None
            }
        })
        .collect();
    if !warnings.is_empty() {
        md.push_str("\n### Warnings\n\n");
        for warning in warnings {
            md.push_str(&warning);
            md.push('\n');
        }
    }

    let failures: Vec<&FuzzTargetReport> = targets.iter().filter(|t| !t.passed).collect();
    if !failures.is_empty() {
        md.push_str("\n### Failures\n");
        for fail in failures {
            md.push_str(&format!("\n#### `{}`\n\n", fail.target));
            if !fail.minimized_artifacts.is_empty() {
                md.push_str(&format!(
                    "Minimized artifacts: {}\n\n",
                    fail.minimized_artifacts
                        .iter()
                        .map(|name| format!("`{name}`"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if !fail.crash_artifacts.is_empty() {
                md.push_str(&format!(
                    "Artifacts: {}\n\n",
                    fail.crash_artifacts
                        .iter()
                        .map(|name| format!("`{name}`"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if let Some(excerpt) = &fail.error_excerpt {
                md.push_str("```text\n");
                md.push_str(excerpt);
                md.push_str("\n```\n");
            }
        }
    }

    md
}

pub(crate) fn render_issue_markdown(
    targets: &[FuzzTargetReport],
    run_url: Option<&str>,
) -> Option<String> {
    let failures: Vec<&FuzzTargetReport> = targets.iter().filter(|t| !t.passed).collect();
    if failures.is_empty() {
        return None;
    }

    let mut md = String::new();
    md.push_str("## Scheduled Fuzzing Failure\n\n");
    if let Some(url) = run_url {
        md.push_str(&format!("Workflow run: {url}\n\n"));
    }
    md.push_str(&format!(
        "{} of {} fuzz targets failed:\n\n",
        failures.len(),
        targets.len()
    ));

    for fail in &failures {
        md.push_str(&format!("### `{}`\n\n", fail.target));
        if !fail.minimized_artifacts.is_empty() {
            md.push_str(&format!(
                "- Minimized reproducers (`tmin`): {}\n",
                fail.minimized_artifacts
                    .iter()
                    .map(|name| format!("`{name}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !fail.crash_artifacts.is_empty() {
            md.push_str(&format!(
                "- Raw crash artifacts: {}\n",
                fail.crash_artifacts
                    .iter()
                    .map(|name| format!("`{name}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        let replay_name = fail
            .minimized_artifacts
            .first()
            .or_else(|| fail.crash_artifacts.first())
            .map(String::as_str)
            .unwrap_or("<artifact-file>");
        md.push_str(&format!(
            "- Local seed check: `just fuzz-check {}`\n",
            fail.target
        ));
        md.push_str(&format!(
            "- Local replay (after downloading artifact): `cargo +nightly fuzz run --fuzz-dir fuzz {} fuzz/artifacts/{}/{}`\n",
            fail.target, fail.target, replay_name
        ));
        if let Some(excerpt) = &fail.error_excerpt {
            md.push_str("\n```text\n");
            md.push_str(excerpt);
            md.push_str("\n```\n");
        }
        md.push('\n');
    }

    Some(md)
}

fn parse_u64_token(input: &str) -> Option<u64> {
    input.split_whitespace().next()?.parse::<u64>().ok()
}

fn extract_metric_u64(line: &str, key: &str) -> Option<u64> {
    let idx = line.find(key)?;
    parse_u64_token(&line[idx + key.len()..])
}

fn fmt_opt_u64(value: Option<u64>) -> String {
    match value {
        Some(v) => v.to_string(),
        None => "-".to_owned(),
    }
}

fn fmt_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_libfuzzer_final_stats_and_done_line() {
        let stderr = "\
#157802\tDONE   cov: 2409 ft: 9908 corp: 1255/166Kb lim: 370 exec/s: 9862 rss: 514Mb
stat::number_of_executed_units: 157802
stat::average_exec_per_sec:     9862
stat::peak_rss_mb:              514
Done 157802 runs in 16 second(s)
";
        let stats = parse_libfuzzer_stats(stderr);
        assert_eq!(
            stats,
            LibFuzzerStats {
                executed_units: Some(157802),
                exec_per_sec: Some(9862),
                cov: Some(2409),
                ft: Some(9908),
                peak_rss_mb: Some(514),
            }
        );
    }

    #[test]
    fn extracts_panic_excerpt_and_renders_summary_and_issue() {
        let stderr = "\
#24942\tREDUCE cov: 2280 ft: 8791 corp: 820/132Kb lim: 370 exec/s: 4157 rss: 486Mb
thread '<unnamed>' panicked at fuzz_targets/parse_digest_auth.rs:58:5:
raw digest auth invariant failed
==5751== ERROR: libFuzzer: deadly signal
Test unit written to fuzz/artifacts/parse_digest_auth/crash-abc
";
        let excerpt = extract_error_excerpt(stderr).unwrap();
        assert!(excerpt.contains("panicked at fuzz_targets/parse_digest_auth.rs"));
        assert!(excerpt.contains("ERROR: libFuzzer: deadly signal"));

        let reports = vec![
            FuzzTargetReport {
                target: "parse_connect_handshake".to_owned(),
                passed: true,
                duration_secs: 300,
                stats: LibFuzzerStats {
                    executed_units: Some(500_000),
                    exec_per_sec: Some(1666),
                    cov: Some(420),
                    ft: Some(1200),
                    peak_rss_mb: Some(128),
                },
                corpus_files: Some(95),
                corpus_bytes: Some(24_576),
                used_dictionary: true,
                crash_artifacts: Vec::new(),
                minimized_artifacts: Vec::new(),
                error_excerpt: None,
            },
            FuzzTargetReport {
                target: "parse_digest_auth".to_owned(),
                passed: false,
                duration_secs: 12,
                stats: LibFuzzerStats {
                    executed_units: Some(24_942),
                    exec_per_sec: Some(4157),
                    cov: Some(2280),
                    ft: Some(8791),
                    peak_rss_mb: Some(486),
                },
                corpus_files: Some(100),
                corpus_bytes: Some(40_960),
                used_dictionary: false,
                crash_artifacts: vec!["crash-abc".to_owned()],
                minimized_artifacts: vec!["minimized-from-abc".to_owned()],
                error_excerpt: Some(excerpt),
            },
        ];

        let summary = render_summary_markdown(
            &reports,
            "Fuzz Summary",
            Some("https://github.com/adamcavendish/aioduct/actions/runs/1"),
        );
        assert!(summary.contains("1/2 passed, 1 failed"));
        assert!(summary.contains("| `parse_connect_handshake` | PASS |"));
        assert!(summary.contains("| `parse_digest_auth` | FAIL |"));
        assert!(summary.contains("`crash-abc`"));

        let issue = render_issue_markdown(
            &reports,
            Some("https://github.com/adamcavendish/aioduct/actions/runs/1"),
        )
        .unwrap();
        assert!(issue.contains("1 of 2 fuzz targets failed"));
        assert!(issue.contains("just fuzz-check parse_digest_auth"));
        assert!(issue.contains("`minimized-from-abc`"));
        assert!(issue.contains("`crash-abc`"));

        // Passing-only reports produce no issue body and no warnings for healthy metrics.
        assert!(render_issue_markdown(&reports[..1], None).is_none());
        assert!(!render_summary_markdown(&reports[..1], "Healthy", None).contains("### Warnings"));

        // Zero coverage or very low throughput on passing targets emits warnings.
        let warn_reports = vec![
            FuzzTargetReport {
                target: "zero_cov".to_owned(),
                passed: true,
                duration_secs: 30,
                stats: LibFuzzerStats {
                    executed_units: Some(100),
                    exec_per_sec: Some(50),
                    cov: Some(0),
                    ft: Some(0),
                    peak_rss_mb: Some(64),
                },
                corpus_files: Some(1),
                corpus_bytes: Some(16),
                used_dictionary: true,
                crash_artifacts: Vec::new(),
                minimized_artifacts: Vec::new(),
                error_excerpt: None,
            },
            FuzzTargetReport {
                target: "slow_target".to_owned(),
                passed: true,
                duration_secs: 60,
                stats: LibFuzzerStats {
                    executed_units: Some(120),
                    exec_per_sec: Some(2),
                    cov: Some(500),
                    ft: Some(1200),
                    peak_rss_mb: Some(256),
                },
                corpus_files: Some(5),
                corpus_bytes: Some(1024),
                used_dictionary: true,
                crash_artifacts: Vec::new(),
                minimized_artifacts: Vec::new(),
                error_excerpt: None,
            },
        ];
        let warned = render_summary_markdown(&warn_reports, "Warned", None);
        assert!(warned.contains("### Warnings"));
        assert!(warned.contains("`zero_cov` reported `cov: 0`"));
        assert!(warned.contains("`slow_target` ran at very low throughput (`exec/s: 2` over 60s)"));
    }
}
