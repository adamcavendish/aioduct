use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const REQUIRED_INFRA_PATHS: &[&str] = &[
    "fuzz/**",
    ".github/workflows/fuzz.yml",
    "xtask/src/fuzz/**",
    "crates/aioduct/src/__fuzz.rs",
    "crates/aioduct-cli/src/__fuzz.rs",
];

/// Verifies that `.github/workflows/fuzz.yml`'s `on.pull_request.paths` covers
/// every source module referenced by `crates/aioduct/src/__fuzz.rs`,
/// `crates/aioduct-cli/src/__fuzz.rs`, and `fuzz/fuzz_targets/*.rs`, and
/// contains no stale paths that match nothing in the repository.
///
/// When `fuzz_dir` is a temporary fixture outside a full repository checkout
/// (missing `.github/workflows/fuzz.yml` or `crates/aioduct/src/__fuzz.rs`),
/// this check is skipped so isolated unit tests keep working.
pub(crate) fn verify_fuzz_workflow_paths(fuzz_dir: &Path) -> Result<(), String> {
    let Some(repo_root) = resolve_repo_root(fuzz_dir) else {
        return Ok(());
    };
    let workflow_path = repo_root.join(".github/workflows/fuzz.yml");
    let fuzz_rs_path = repo_root.join("crates/aioduct/src/__fuzz.rs");
    if !workflow_path.is_file() || !fuzz_rs_path.is_file() {
        return Ok(());
    }

    let workflow_content = fs::read_to_string(&workflow_path)
        .map_err(|err| format!("failed to read `{}`: {err}", workflow_path.display()))?;
    let workflow_paths = parse_pr_paths(&workflow_content)?;
    if workflow_paths.is_empty() {
        return Err(format!(
            "`{}` has no `on.pull_request.paths` entries",
            workflow_path.display()
        ));
    }

    verify_no_stale_workflow_paths(&repo_root, &workflow_paths)?;
    verify_no_redundant_workflow_paths(&workflow_paths)?;

    for required in REQUIRED_INFRA_PATHS {
        if !workflow_paths.iter().any(|p| p == required) {
            return Err(format!(
                "`{}` is missing required infrastructure path `{required}` in `on.pull_request.paths`",
                workflow_path.display()
            ));
        }
    }

    let expected_sources = discover_fuzzed_source_paths(&repo_root, fuzz_dir)?;
    let mut missing = Vec::new();
    for source in &expected_sources {
        if !workflow_paths
            .iter()
            .any(|pattern| pattern_covers_source(pattern, source))
        {
            missing.push(source.as_str());
        }
    }

    if !missing.is_empty() {
        return Err(format!(
            "`{}` `on.pull_request.paths` is missing fuzzed source path(s): {}",
            workflow_path.display(),
            missing.join(", ")
        ));
    }

    Ok(())
}

fn resolve_repo_root(fuzz_dir: &Path) -> Option<PathBuf> {
    if fuzz_dir == Path::new("fuzz") {
        Some(PathBuf::from("."))
    } else {
        fuzz_dir.parent().map(Path::to_path_buf)
    }
}

fn parse_pr_paths(yaml: &str) -> Result<Vec<String>, String> {
    let mut in_on = false;
    let mut in_pr = false;
    let mut paths_indent: Option<usize> = None;
    let mut out = Vec::new();

    for raw_line in yaml.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_line.len() - raw_line.trim_start_matches(' ').len();

        if indent == 0 {
            in_on = trimmed == "on:";
            in_pr = false;
            paths_indent = None;
            continue;
        }
        if !in_on {
            continue;
        }
        if let Some(p_indent) = paths_indent {
            if indent <= p_indent && !trimmed.starts_with('-') {
                paths_indent = None;
                in_pr = false;
            } else if let Some(rest) = trimmed.strip_prefix('-') {
                let item = rest.trim().trim_matches('"').trim_matches('\'').to_owned();
                if !item.is_empty() {
                    out.push(item);
                }
                continue;
            }
        }
        if indent == 2 {
            in_pr = trimmed == "pull_request:";
            paths_indent = None;
            continue;
        }
        if in_pr && trimmed == "paths:" {
            paths_indent = Some(indent);
        }
    }

    Ok(out)
}

fn verify_no_stale_workflow_paths(repo_root: &Path, patterns: &[String]) -> Result<(), String> {
    for pattern in patterns {
        let exists = if let Some(dir_prefix) = pattern.strip_suffix("/**") {
            repo_root.join(dir_prefix).is_dir()
        } else if pattern.contains('*') {
            let parent = pattern.split('*').next().unwrap_or("");
            let parent = parent.trim_end_matches('/');
            repo_root.join(parent).exists()
        } else {
            repo_root.join(pattern).exists()
        };
        if !exists {
            return Err(format!(
                "stale `.github/workflows/fuzz.yml` path `{pattern}` does not match any existing file or directory"
            ));
        }
    }
    Ok(())
}

fn discover_fuzzed_source_paths(
    repo_root: &Path,
    fuzz_dir: &Path,
) -> Result<BTreeSet<String>, String> {
    let mut sources = BTreeSet::new();

    // 1. Every `use crate::<module>::...` in `crates/aioduct/src/__fuzz.rs`
    //    and `crates/aioduct-cli/src/__fuzz.rs`.
    let fuzz_rs = fs::read_to_string(repo_root.join("crates/aioduct/src/__fuzz.rs"))
        .map_err(|err| format!("failed to read `crates/aioduct/src/__fuzz.rs`: {err}"))?;
    for module_segments in extract_use_module_paths(&fuzz_rs, "crate::") {
        if let Some(rel) =
            resolve_crate_module_path(repo_root, "crates/aioduct/src", &module_segments)
        {
            sources.insert(rel);
        }
    }

    let cli_fuzz_rs_path = repo_root.join("crates/aioduct-cli/src/__fuzz.rs");
    if cli_fuzz_rs_path.is_file() {
        let cli_fuzz_rs = fs::read_to_string(&cli_fuzz_rs_path)
            .map_err(|err| format!("failed to read `{}`: {err}", cli_fuzz_rs_path.display()))?;
        for module_segments in extract_use_module_paths(&cli_fuzz_rs, "crate::") {
            if let Some(rel) =
                resolve_crate_module_path(repo_root, "crates/aioduct-cli/src", &module_segments)
            {
                sources.insert(rel);
            }
        }
    }

    // 2. Direct `use aioduct::<module>::...`, `use aioduct_cli::<module>::...`,
    //    and `use aioduct_dpdk_net::...` in `fuzz/fuzz_targets/**/*.rs` and `fuzz/src/**/*.rs`.
    let mut fuzz_sources = Vec::new();
    collect_rs_files(&fuzz_dir.join("fuzz_targets"), &mut fuzz_sources)?;
    let support_src_dir = fuzz_dir.join("src");
    if support_src_dir.is_dir() {
        collect_rs_files(&support_src_dir, &mut fuzz_sources)?;
    }
    for path in fuzz_sources {
        let content = fs::read_to_string(&path)
            .map_err(|err| format!("failed to read `{}`: {err}", path.display()))?;
        for module_segments in extract_use_module_paths(&content, "aioduct::") {
            if module_segments.first().map(String::as_str) == Some("__fuzz") {
                continue;
            }
            if let Some(rel) =
                resolve_crate_module_path(repo_root, "crates/aioduct/src", &module_segments)
            {
                sources.insert(rel);
            }
        }
        for module_segments in extract_use_module_paths(&content, "aioduct_cli::") {
            if module_segments.first().map(String::as_str) == Some("__fuzz") {
                continue;
            }
            if let Some(rel) =
                resolve_crate_module_path(repo_root, "crates/aioduct-cli/src", &module_segments)
            {
                sources.insert(rel);
            }
        }
        if content.contains("aioduct_dpdk_net::") {
            sources.insert("crates/aioduct-dpdk-net/**".to_owned());
        }
    }

    Ok(sources)
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries =
        fs::read_dir(dir).map_err(|err| format!("failed to read `{}`: {err}", dir.display()))?;
    for entry in entries {
        let entry =
            entry.map_err(|err| format!("failed to read entry in `{}`: {err}", dir.display()))?;
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out)?;
        } else if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    out.sort();
    Ok(())
}

fn verify_no_redundant_workflow_paths(patterns: &[String]) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    for pattern in patterns {
        if !seen.insert(pattern.as_str()) {
            return Err(format!(
                "duplicate `.github/workflows/fuzz.yml` path `{pattern}` in `on.pull_request.paths`"
            ));
        }
    }
    for pattern in patterns {
        if let Some(covering) = patterns.iter().find(|other| {
            *other != pattern && other.ends_with("/**") && pattern_covers_source(other, pattern)
        }) {
            return Err(format!(
                "redundant `.github/workflows/fuzz.yml` path `{pattern}` is already covered by `{covering}`"
            ));
        }
    }
    Ok(())
}

fn extract_use_module_paths(source: &str, prefix: &str) -> Vec<Vec<String>> {
    let needle = format!("use {prefix}");
    let stripped: String = source
        .lines()
        .map(|line| line.split("//").next().unwrap_or(line))
        .collect::<Vec<_>>()
        .join(" ");
    let mut paths = Vec::new();
    for stmt in stripped.split(';') {
        let Some(idx) = stmt.find(&needle) else {
            continue;
        };
        let rest = stmt[idx + needle.len()..].trim();
        if let Some((base, inner)) = rest.split_once('{') {
            let base_segments: Vec<String> = base
                .trim()
                .trim_end_matches("::")
                .split("::")
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            let group = inner.split('}').next().unwrap_or("");
            for item in group.split(',') {
                let item = item.trim().split(" as ").next().unwrap_or("").trim();
                if item.is_empty() || item == "self" {
                    if !base_segments.is_empty() {
                        paths.push(base_segments.clone());
                    }
                    continue;
                }
                let mut segments = base_segments.clone();
                segments.extend(
                    item.split("::")
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned),
                );
                if !segments.is_empty() {
                    paths.push(segments);
                }
            }
        } else {
            let head = rest
                .split([' ', '}'])
                .next()
                .unwrap_or("")
                .trim_end_matches("::");
            let segments: Vec<String> = head
                .split("::")
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            if !segments.is_empty() {
                paths.push(segments);
            }
        }
    }
    paths
}

fn resolve_crate_module_path(
    repo_root: &Path,
    crate_src_rel: &str,
    segments: &[String],
) -> Option<String> {
    let src_root = repo_root.join(crate_src_rel);
    // Drop trailing item/symbol segments and `fuzz_harness` until we match a real `.rs` file or directory.
    let mut candidate_len = segments.len();
    while candidate_len > 0 {
        let slice = &segments[..candidate_len];
        let mut rel_parts: Vec<&str> = slice.iter().map(String::as_str).collect();

        // Handle `<mod>_fuzz_harness` sibling re-exports such as `client::proxy_connect_fuzz_harness`.
        if let Some(last) = rel_parts.last_mut()
            && let Some(stripped) = last.strip_suffix("_fuzz_harness")
        {
            *last = stripped;
        }

        if !matches!(
            rel_parts.last().copied(),
            Some("fuzz_harness" | "fuzz_shim")
        ) {
            let joined = rel_parts.join("/");
            let file_path = src_root.join(format!("{joined}.rs"));
            if file_path.is_file() {
                return Some(format!("{crate_src_rel}/{joined}.rs"));
            }
            let dir_path = src_root.join(&joined);
            if dir_path.is_dir() {
                return Some(format!("{crate_src_rel}/{joined}/**"));
            }
        }
        candidate_len -= 1;
    }
    None
}

fn pattern_covers_source(pattern: &str, source: &str) -> bool {
    if pattern == source {
        return true;
    }
    if let Some(dir_prefix) = pattern.strip_suffix("/**") {
        let prefix_slash = format!("{dir_prefix}/");
        if source.starts_with(&prefix_slash) {
            return true;
        }
    }
    // Allow `dir/mod.rs` to cover a module directory when the harness lives in `mod.rs`
    // (for example `crates/aioduct/src/response/mod.rs` for `crate::response::fuzz_harness`).
    if let Some(source_dir) = source.strip_suffix("/**")
        && pattern == format!("{source_dir}/mod.rs")
    {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pull_request_paths_only() {
        let yaml = r#"
name: Fuzz

on:
  pull_request:
    paths:
      - "fuzz/**"
      - ".github/workflows/fuzz.yml"
      - 'crates/aioduct/src/redirect.rs'
  schedule:
    - cron: "0 3 * * *"
"#;
        let parsed = parse_pr_paths(yaml).unwrap();
        assert_eq!(
            parsed,
            vec![
                "fuzz/**",
                ".github/workflows/fuzz.yml",
                "crates/aioduct/src/redirect.rs",
            ]
        );
    }

    #[test]
    fn pattern_matching_covers_files_subdirectories_and_mod_rs() {
        assert!(pattern_covers_source(
            "crates/aioduct/src/forward/**",
            "crates/aioduct/src/forward/**"
        ));
        assert!(pattern_covers_source(
            "crates/aioduct/src/forward/**",
            "crates/aioduct/src/forward/hop_by_hop.rs"
        ));
        assert!(pattern_covers_source(
            "crates/aioduct/src/response/mod.rs",
            "crates/aioduct/src/response/**"
        ));
        assert!(!pattern_covers_source(
            "crates/aioduct/src/forwarded.rs",
            "crates/aioduct/src/forward/**"
        ));
    }

    #[test]
    fn real_repo_fuzz_workflow_paths_are_in_sync() {
        // `CARGO_MANIFEST_DIR` for xtask is `<repo>/xtask`.
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let fuzz_dir = repo_root.join("fuzz");
        let discovered = discover_fuzzed_source_paths(repo_root, &fuzz_dir).unwrap();
        assert!(
            discovered.len() >= 25,
            "expected >= 25 discovered fuzzed source paths, got {}",
            discovered.len()
        );
        for expected in [
            "crates/aioduct/src/h2_h3_field_policy.rs",
            "crates/aioduct/src/forward/**",
            "crates/aioduct/src/redirect.rs",
            "crates/aioduct-cli/src/download/checksum_spec.rs",
            "crates/aioduct-cli/src/download/control_file_format.rs",
            "crates/aioduct-cli/src/download/filename.rs",
            "crates/aioduct-cli/src/download/piece/bitfield.rs",
            "crates/aioduct-cli/src/download/webdav_xml.rs",
            "crates/aioduct-dpdk-net/**",
        ] {
            assert!(
                discovered.contains(expected),
                "expected `{expected}` in discovered fuzzed sources: {discovered:?}"
            );
        }
        verify_fuzz_workflow_paths(&fuzz_dir).unwrap();
    }

    #[test]
    fn detects_missing_fuzzed_source_and_stale_workflow_paths() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("aioduct-workflow-paths-test-{unique}"));
        let _ = fs::remove_dir_all(&root);

        fs::create_dir_all(root.join(".github/workflows")).unwrap();
        fs::create_dir_all(root.join("xtask/src/fuzz")).unwrap();
        fs::create_dir_all(root.join("crates/aioduct/src")).unwrap();
        fs::create_dir_all(root.join("crates/aioduct-cli/src/download")).unwrap();
        fs::create_dir_all(root.join("fuzz/fuzz_targets")).unwrap();
        fs::write(root.join("crates/aioduct/src/foo.rs"), "").unwrap();
        fs::write(
            root.join("crates/aioduct/src/__fuzz.rs"),
            "pub mod foo { pub use crate::foo::fuzz_harness::parse; }\n",
        )
        .unwrap();
        fs::write(root.join("crates/aioduct-cli/src/download/bar.rs"), "").unwrap();
        fs::write(
            root.join("crates/aioduct-cli/src/__fuzz.rs"),
            "pub mod bar { pub use crate::download::bar::parse; }\n",
        )
        .unwrap();

        // Missing `crates/aioduct-cli/src/__fuzz.rs` infra path must fail.
        fs::write(
            root.join(".github/workflows/fuzz.yml"),
            "on:\n  pull_request:\n    paths:\n      - \"fuzz/**\"\n      - \".github/workflows/fuzz.yml\"\n      - \"xtask/src/fuzz/**\"\n      - \"crates/aioduct/src/__fuzz.rs\"\n      - \"crates/aioduct/src/foo.rs\"\n",
        )
        .unwrap();
        let err = verify_fuzz_workflow_paths(&root.join("fuzz")).unwrap_err();
        assert!(err.contains("crates/aioduct-cli/src/__fuzz.rs"), "{err}");

        // Missing `crates/aioduct-cli/src/download/bar.rs` from `fuzz.yml` must fail.
        fs::write(
            root.join(".github/workflows/fuzz.yml"),
            "on:\n  pull_request:\n    paths:\n      - \"fuzz/**\"\n      - \".github/workflows/fuzz.yml\"\n      - \"xtask/src/fuzz/**\"\n      - \"crates/aioduct/src/__fuzz.rs\"\n      - \"crates/aioduct-cli/src/__fuzz.rs\"\n      - \"crates/aioduct/src/foo.rs\"\n",
        )
        .unwrap();
        let err = verify_fuzz_workflow_paths(&root.join("fuzz")).unwrap_err();
        assert!(
            err.contains("crates/aioduct-cli/src/download/bar.rs"),
            "{err}"
        );

        // Missing `crates/aioduct/src/foo.rs` from `fuzz.yml` must fail.
        fs::write(
            root.join(".github/workflows/fuzz.yml"),
            "on:\n  pull_request:\n    paths:\n      - \"fuzz/**\"\n      - \".github/workflows/fuzz.yml\"\n      - \"xtask/src/fuzz/**\"\n      - \"crates/aioduct/src/__fuzz.rs\"\n      - \"crates/aioduct-cli/src/__fuzz.rs\"\n      - \"crates/aioduct-cli/src/download/bar.rs\"\n",
        )
        .unwrap();
        let err = verify_fuzz_workflow_paths(&root.join("fuzz")).unwrap_err();
        assert!(err.contains("crates/aioduct/src/foo.rs"), "{err}");

        // Stale non-existent path in `fuzz.yml` must fail.
        fs::write(
            root.join(".github/workflows/fuzz.yml"),
            "on:\n  pull_request:\n    paths:\n      - \"fuzz/**\"\n      - \".github/workflows/fuzz.yml\"\n      - \"xtask/src/fuzz/**\"\n      - \"crates/aioduct/src/__fuzz.rs\"\n      - \"crates/aioduct-cli/src/__fuzz.rs\"\n      - \"crates/aioduct/src/foo.rs\"\n      - \"crates/aioduct-cli/src/download/bar.rs\"\n      - \"crates/aioduct/src/does_not_exist.rs\"\n",
        )
        .unwrap();
        let err = verify_fuzz_workflow_paths(&root.join("fuzz")).unwrap_err();
        assert!(err.contains("does_not_exist.rs"), "{err}");

        // Matching paths succeed (including when an `on.push.paths` block precedes `pull_request`).
        fs::write(
            root.join(".github/workflows/fuzz.yml"),
            "on:\n  push:\n    branches: [main]\n    paths:\n      - \"fuzz/**\"\n      - \"crates/aioduct/src/**\"\n  pull_request:\n    paths:\n      - \"fuzz/**\"\n      - \".github/workflows/fuzz.yml\"\n      - \"xtask/src/fuzz/**\"\n      - \"crates/aioduct/src/__fuzz.rs\"\n      - \"crates/aioduct-cli/src/__fuzz.rs\"\n      - \"crates/aioduct/src/foo.rs\"\n      - \"crates/aioduct-cli/src/download/bar.rs\"\n",
        )
        .unwrap();
        verify_fuzz_workflow_paths(&root.join("fuzz")).unwrap();

        // Redundant path covered by a wildcard directory must fail.
        fs::write(
            root.join(".github/workflows/fuzz.yml"),
            "on:\n  pull_request:\n    paths:\n      - \"fuzz/**\"\n      - \".github/workflows/fuzz.yml\"\n      - \"xtask/src/fuzz/**\"\n      - \"crates/aioduct/src/__fuzz.rs\"\n      - \"crates/aioduct-cli/src/__fuzz.rs\"\n      - \"crates/aioduct/src/foo.rs\"\n      - \"crates/aioduct-cli/src/**\"\n      - \"crates/aioduct-cli/src/download/bar.rs\"\n",
        )
        .unwrap();
        let err = verify_fuzz_workflow_paths(&root.join("fuzz")).unwrap_err();
        assert!(err.contains("redundant"), "{err}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn extracts_multiline_and_grouped_use_paths() {
        let src = r#"
pub use crate::alpha::fuzz_harness::{
    run_one, // inline comment
    sub::run_two,
};
use crate::beta::gamma;
"#;
        let paths = extract_use_module_paths(src, "crate::");
        assert!(paths.contains(&vec![
            "alpha".to_owned(),
            "fuzz_harness".to_owned(),
            "run_one".to_owned()
        ]));
        assert!(paths.contains(&vec![
            "alpha".to_owned(),
            "fuzz_harness".to_owned(),
            "sub".to_owned(),
            "run_two".to_owned()
        ]));
        assert!(paths.contains(&vec!["beta".to_owned(), "gamma".to_owned()]));
    }

    #[test]
    fn discovers_sources_from_nested_target_and_support_modules() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("aioduct-workflow-paths-nested-{unique}"));
        let _ = fs::remove_dir_all(&root);

        fs::create_dir_all(root.join(".github/workflows")).unwrap();
        fs::create_dir_all(root.join("xtask/src/fuzz")).unwrap();
        fs::create_dir_all(root.join("crates/aioduct/src")).unwrap();
        fs::create_dir_all(root.join("crates/aioduct-cli/src")).unwrap();
        fs::create_dir_all(root.join("fuzz/fuzz_targets/multi")).unwrap();
        fs::create_dir_all(root.join("fuzz/src")).unwrap();

        fs::write(root.join("crates/aioduct/src/__fuzz.rs"), "").unwrap();
        fs::write(root.join("crates/aioduct-cli/src/__fuzz.rs"), "").unwrap();
        fs::write(root.join("crates/aioduct/src/nested_mod.rs"), "").unwrap();
        fs::write(root.join("crates/aioduct/src/support_mod.rs"), "").unwrap();
        fs::write(
            root.join("fuzz/fuzz_targets/multi/sub.rs"),
            "use aioduct::nested_mod::run;\n",
        )
        .unwrap();
        fs::write(
            root.join("fuzz/src/support.rs"),
            "use aioduct::support_mod::helper;\n",
        )
        .unwrap();
        fs::write(
            root.join(".github/workflows/fuzz.yml"),
            "on:\n  pull_request:\n    paths:\n      - \"fuzz/**\"\n      - \".github/workflows/fuzz.yml\"\n      - \"xtask/src/fuzz/**\"\n      - \"crates/aioduct/src/__fuzz.rs\"\n      - \"crates/aioduct-cli/src/__fuzz.rs\"\n",
        )
        .unwrap();

        let err = verify_fuzz_workflow_paths(&root.join("fuzz")).unwrap_err();
        assert!(err.contains("crates/aioduct/src/nested_mod.rs"), "{err}");
        assert!(err.contains("crates/aioduct/src/support_mod.rs"), "{err}");

        fs::write(
            root.join(".github/workflows/fuzz.yml"),
            "on:\n  pull_request:\n    paths:\n      - \"fuzz/**\"\n      - \".github/workflows/fuzz.yml\"\n      - \"xtask/src/fuzz/**\"\n      - \"crates/aioduct/src/__fuzz.rs\"\n      - \"crates/aioduct-cli/src/__fuzz.rs\"\n      - \"crates/aioduct/src/nested_mod.rs\"\n      - \"crates/aioduct/src/support_mod.rs\"\n",
        )
        .unwrap();
        verify_fuzz_workflow_paths(&root.join("fuzz")).unwrap();

        let _ = fs::remove_dir_all(&root);
    }
}
