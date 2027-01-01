use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use super::DEFAULT_FUZZ_DIR;

/// Root export facades (`crates/<crate>/src/__fuzz.rs`) are tracked separately
/// so adding thin `pub use` re-exports does not trip the per-shim limit.
const EXPORT_ROOT_MAX_LINES: usize = 600;
const EXPORT_ROOT_FILES: &[&str] = &[
    "crates/aioduct/src/__fuzz.rs",
    "crates/aioduct-cli/src/__fuzz.rs",
];

/// Default maximum line count for any new/unlisted `*fuzz*.rs` shim under `crates/*/src/`.
const NEW_IN_CRATE_FUZZ_SHIM_MAX_LINES: usize = 250;

/// Ratcheted total line ceiling across all non-root `*fuzz*.rs` files under `crates/*/src/`.
const TOTAL_IN_CRATE_FUZZ_FILE_LINES_BUDGET: usize = 53_584;

/// Legacy in-crate `*fuzz*.rs` files currently exceeding `NEW_IN_CRATE_FUZZ_SHIM_MAX_LINES`.
/// Entries may only decrease or be removed when migrated under `fuzz/`.
const LEGACY_IN_CRATE_FUZZ_FILE_BUDGETS: &[(&str, usize)] = &[
    ("crates/aioduct/src/cache/fuzz_harness.rs", 331),
    ("crates/aioduct/src/chunk_download/fuzz_harness.rs", 5_729),
    (
        "crates/aioduct/src/client/connection_lifecycle/fuzz_harness.rs",
        3_091,
    ),
    ("crates/aioduct/src/client/flow_fuzz_harness.rs", 1_776),
    ("crates/aioduct/src/digest_auth/fuzz_harness.rs", 753),
    ("crates/aioduct/src/dns/dnssec/fuzz_harness.rs", 2_690),
    (
        "crates/aioduct/src/dns/machine/dnssec_fuzz_harness.rs",
        2_371,
    ),
    ("crates/aioduct/src/dns/machine/fuzz_harness.rs", 8_937),
    ("crates/aioduct/src/dns/system_conf/fuzz_harness.rs", 1_008),
    ("crates/aioduct/src/dns/wire/fuzz_harness.rs", 1_215),
    ("crates/aioduct/src/forward/fuzz_harness.rs", 2_722),
    ("crates/aioduct/src/h2_proto/fuzz_harness.rs", 2_624),
    ("crates/aioduct/src/h2_transport/fuzz_harness.rs", 3_137),
    ("crates/aioduct/src/h3_proto/fuzz_harness.rs", 1_583),
    ("crates/aioduct/src/h3_transport/fuzz_harness.rs", 2_415),
    ("crates/aioduct/src/happy_eyeballs/fuzz_harness.rs", 2_547),
    (
        "crates/aioduct/src/message_signatures/fuzz_harness.rs",
        1_880,
    ),
    ("crates/aioduct/src/observer/fuzz_harness.rs", 2_094),
    (
        "crates/aioduct/src/pool/scheduler/supervisor_fuzz_harness.rs",
        517,
    ),
    (
        "crates/aioduct/src/pool/scheduler/tcp_wait_fuzz_harness.rs",
        1_350,
    ),
    ("crates/aioduct/src/quic/fuzz_harness.rs", 1_553),
    ("crates/aioduct/src/upgrade/fuzz_harness.rs", 3_059),
];

/// Ratcheted total line ceiling across all inline `mod fuzz_harness { ... }` blocks
/// inside production source files.
const TOTAL_INLINE_FUZZ_MOD_LINES_BUDGET: usize = 19_436;

/// Legacy production files containing inline `mod fuzz_harness { ... }` blocks.
/// Unlisted files have an implicit ceiling of `0`.
const LEGACY_INLINE_FUZZ_MOD_BUDGETS: &[(&str, usize)] = &[
    ("crates/aioduct/src/alt_svc.rs", 49),
    ("crates/aioduct/src/bandwidth/mod.rs", 697),
    ("crates/aioduct/src/body/mod.rs", 447),
    ("crates/aioduct/src/client/dispatch_machine.rs", 581),
    ("crates/aioduct/src/client/execute_machine.rs", 621),
    ("crates/aioduct/src/client/h2_peer_settings.rs", 275),
    ("crates/aioduct/src/client/proxy_connect/handshake.rs", 764),
    ("crates/aioduct/src/client/proxy_connect/machine.rs", 481),
    ("crates/aioduct/src/client/service_binding.rs", 365),
    ("crates/aioduct/src/content_range.rs", 17),
    ("crates/aioduct/src/decompress.rs", 199),
    ("crates/aioduct/src/digest_fields.rs", 91),
    ("crates/aioduct/src/dns/config.rs", 28),
    ("crates/aioduct/src/dns/driver/engine.rs", 1_873),
    ("crates/aioduct/src/dns/driver/pool/doh.rs", 1_220),
    ("crates/aioduct/src/dns/driver/pool/mod.rs", 604),
    ("crates/aioduct/src/dns/proto/doh.rs", 55),
    ("crates/aioduct/src/dns/proto/doh3.rs", 92),
    ("crates/aioduct/src/dns/proto/doq.rs", 227),
    ("crates/aioduct/src/dns/proto/framed.rs", 669),
    ("crates/aioduct/src/dns/proto/pool.rs", 1_341),
    ("crates/aioduct/src/endpoint_discovery/membership.rs", 286),
    ("crates/aioduct/src/h2_h3_field_policy.rs", 83),
    ("crates/aioduct/src/h2c_probe.rs", 215),
    ("crates/aioduct/src/h3_admission.rs", 464),
    ("crates/aioduct/src/http_date.rs", 64),
    ("crates/aioduct/src/http_field.rs", 19),
    ("crates/aioduct/src/message_framing.rs", 101),
    ("crates/aioduct/src/multipart.rs", 101),
    ("crates/aioduct/src/pool/coalescing.rs", 783),
    ("crates/aioduct/src/pool/h2_exchange.rs", 790),
    ("crates/aioduct/src/pool/scheduler.rs", 1_482),
    ("crates/aioduct/src/problem.rs", 9),
    ("crates/aioduct/src/proxy/connect_proto.rs", 195),
    ("crates/aioduct/src/proxy/mod.rs", 211),
    ("crates/aioduct/src/proxy/socks4_proto.rs", 244),
    ("crates/aioduct/src/proxy/socks5_proto.rs", 327),
    ("crates/aioduct/src/proxy_credential.rs", 74),
    ("crates/aioduct/src/redirect.rs", 29),
    ("crates/aioduct/src/request/retry_machine.rs", 490),
    ("crates/aioduct/src/response/body_transforms.rs", 560),
    ("crates/aioduct/src/response/mod.rs", 26),
    ("crates/aioduct/src/retry.rs", 37),
    ("crates/aioduct/src/sse/stream.rs", 457),
    ("crates/aioduct/src/throttle.rs", 89),
    ("crates/aioduct/src/timeout.rs", 1_461),
    ("crates/aioduct/src/wasmtime/policy_core.rs", 143),
];

/// Legacy in-crate `*fuzz*.rs` files that still embed `#[cfg(test)]` modules.
/// Regression tests belong in `fuzz/seeds/` or `fuzz/src/` unit tests.
const LEGACY_IN_CRATE_FUZZ_CFG_TEST_FILES: &[&str] = &[
    "crates/aioduct/src/digest_auth/fuzz_harness.rs",
    "crates/aioduct/src/dns/dnssec/fuzz_harness.rs",
    "crates/aioduct/src/dns/machine/fuzz_harness.rs",
    "crates/aioduct/src/dns/system_conf/fuzz_harness.rs",
    "crates/aioduct/src/h3_transport/fuzz_harness.rs",
    "crates/aioduct/src/pool/scheduler/tcp_wait_fuzz_harness.rs",
];

/// Default maximum line count for any Rust source file under `fuzz/fuzz_targets/`.
const FUZZ_TARGET_FILE_MAX_LINES: usize = 1_500;

/// Legacy target source files currently exceeding `FUZZ_TARGET_FILE_MAX_LINES`.
/// Split oversized targets into `fuzz_targets/<target>/main.rs` plus submodules.
const LEGACY_FUZZ_TARGET_FILE_BUDGETS: &[(&str, usize)] = &[
    ("fuzz/fuzz_targets/fuzz_dns_exchange_lookup.rs", 1_557),
    ("fuzz/fuzz_targets/fuzz_dpdk_net_arp_udp_stack.rs", 1_674),
];

#[derive(Debug, Clone)]
pub(crate) struct CheckLayoutArgs {
    pub(crate) fuzz_dir: PathBuf,
    pub(crate) print_budget: bool,
    pub(crate) show_help: bool,
}

#[derive(Debug, Clone)]
struct LayoutBudgets<'a> {
    export_root_max_lines: usize,
    export_root_files: &'a [&'a str],
    new_in_crate_fuzz_shim_max_lines: usize,
    total_in_crate_fuzz_file_lines_budget: usize,
    legacy_in_crate_fuzz_file_budgets: &'a [(&'a str, usize)],
    total_inline_fuzz_mod_lines_budget: usize,
    legacy_inline_fuzz_mod_budgets: &'a [(&'a str, usize)],
    legacy_in_crate_fuzz_cfg_test_files: &'a [&'a str],
    fuzz_target_file_max_lines: usize,
    legacy_fuzz_target_file_budgets: &'a [(&'a str, usize)],
}

const DEFAULT_BUDGETS: LayoutBudgets<'static> = LayoutBudgets {
    export_root_max_lines: EXPORT_ROOT_MAX_LINES,
    export_root_files: EXPORT_ROOT_FILES,
    new_in_crate_fuzz_shim_max_lines: NEW_IN_CRATE_FUZZ_SHIM_MAX_LINES,
    total_in_crate_fuzz_file_lines_budget: TOTAL_IN_CRATE_FUZZ_FILE_LINES_BUDGET,
    legacy_in_crate_fuzz_file_budgets: LEGACY_IN_CRATE_FUZZ_FILE_BUDGETS,
    total_inline_fuzz_mod_lines_budget: TOTAL_INLINE_FUZZ_MOD_LINES_BUDGET,
    legacy_inline_fuzz_mod_budgets: LEGACY_INLINE_FUZZ_MOD_BUDGETS,
    legacy_in_crate_fuzz_cfg_test_files: LEGACY_IN_CRATE_FUZZ_CFG_TEST_FILES,
    fuzz_target_file_max_lines: FUZZ_TARGET_FILE_MAX_LINES,
    legacy_fuzz_target_file_budgets: LEGACY_FUZZ_TARGET_FILE_BUDGETS,
};

#[derive(Debug, Default)]
struct MeasuredLayout {
    export_roots: BTreeMap<String, usize>,
    in_crate_fuzz_files: BTreeMap<String, usize>,
    in_crate_fuzz_total: usize,
    inline_fuzz_mods: BTreeMap<String, usize>,
    inline_fuzz_total: usize,
    in_crate_fuzz_cfg_test_files: BTreeSet<String>,
    fuzz_target_files: BTreeMap<String, usize>,
}

pub(crate) fn parse_check_layout_args(
    mut args: impl Iterator<Item = String>,
) -> Result<CheckLayoutArgs, String> {
    let mut fuzz_dir = PathBuf::from(DEFAULT_FUZZ_DIR);
    let mut print_budget = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                return Ok(CheckLayoutArgs {
                    fuzz_dir,
                    print_budget,
                    show_help: true,
                });
            }
            "--fuzz-dir" => {
                let value = super::next_non_empty(&mut args, "--fuzz-dir")?;
                fuzz_dir = PathBuf::from(value);
            }
            "--print-budget" => {
                print_budget = true;
            }
            other => {
                return Err(format!("unknown `fuzz check-layout` argument `{other}`"));
            }
        }
    }

    Ok(CheckLayoutArgs {
        fuzz_dir,
        print_budget,
        show_help: false,
    })
}

pub(crate) fn run_check_layout(cli: CheckLayoutArgs) -> Result<(), String> {
    let repo_root = resolve_repo_root(&cli.fuzz_dir)?;
    let measured = measure_fuzz_layout(&repo_root, &cli.fuzz_dir, &DEFAULT_BUDGETS)?;

    if cli.print_budget {
        print_budget_report(&measured, &DEFAULT_BUDGETS);
    }

    let violations = validate_layout(&measured, &DEFAULT_BUDGETS);
    if !violations.is_empty() {
        return Err(format!(
            "fuzz layout check failed ({} issue(s)):\n{}",
            violations.len(),
            violations
                .iter()
                .map(|msg| format!("  - {msg}"))
                .collect::<Vec<_>>()
                .join("\n")
        ));
    }

    Ok(())
}

fn resolve_repo_root(fuzz_dir: &Path) -> Result<PathBuf, String> {
    if fuzz_dir == Path::new(DEFAULT_FUZZ_DIR) {
        Ok(PathBuf::from("."))
    } else {
        fuzz_dir.parent().map(Path::to_path_buf).ok_or_else(|| {
            format!(
                "cannot derive repository root from `{}`",
                fuzz_dir.display()
            )
        })
    }
}

fn measure_fuzz_layout(
    repo_root: &Path,
    fuzz_dir: &Path,
    budgets: &LayoutBudgets<'_>,
) -> Result<MeasuredLayout, String> {
    let mut measured = MeasuredLayout::default();
    let export_roots: BTreeSet<&str> = budgets.export_root_files.iter().copied().collect();

    let crates_dir = repo_root.join("crates");
    if crates_dir.is_dir() {
        let mut crate_rs_files = Vec::new();
        let entries = fs::read_dir(&crates_dir)
            .map_err(|err| format!("failed to read `{}`: {err}", crates_dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|err| {
                format!("failed to read entry in `{}`: {err}", crates_dir.display())
            })?;
            let src_dir = entry.path().join("src");
            if src_dir.is_dir() {
                collect_rs_files(&src_dir, &mut crate_rs_files)?;
            }
        }
        crate_rs_files.sort();

        for path in crate_rs_files {
            let rel = rel_path_string(repo_root, &path)?;
            let content = fs::read_to_string(&path)
                .map_err(|err| format!("failed to read `{}`: {err}", path.display()))?;
            let lines = count_lines(&content);
            let file_name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("");

            if export_roots.contains(rel.as_str()) {
                measured.export_roots.insert(rel, lines);
                continue;
            }

            if file_name.contains("fuzz") {
                if has_cfg_test_attribute(&content) {
                    measured.in_crate_fuzz_cfg_test_files.insert(rel.clone());
                }
                measured.in_crate_fuzz_total += lines;
                measured.in_crate_fuzz_files.insert(rel, lines);
            } else {
                let inline_lines = count_inline_fuzz_harness_lines(&content);
                if inline_lines > 0 {
                    measured.inline_fuzz_total += inline_lines;
                    measured.inline_fuzz_mods.insert(rel, inline_lines);
                }
            }
        }
    }

    let targets_dir = fuzz_dir.join("fuzz_targets");
    if targets_dir.is_dir() {
        let mut target_files = Vec::new();
        collect_rs_files(&targets_dir, &mut target_files)?;
        target_files.sort();
        for path in target_files {
            let rel = rel_path_string(repo_root, &path)?;
            let content = fs::read_to_string(&path)
                .map_err(|err| format!("failed to read `{}`: {err}", path.display()))?;
            measured
                .fuzz_target_files
                .insert(rel, count_lines(&content));
        }
    }

    Ok(measured)
}

fn validate_layout(measured: &MeasuredLayout, budgets: &LayoutBudgets<'_>) -> Vec<String> {
    let mut violations = Vec::new();

    for (path, &lines) in &measured.export_roots {
        if lines > budgets.export_root_max_lines {
            violations.push(format!(
                "export facade `{path}` has {lines} lines (ceiling {})",
                budgets.export_root_max_lines
            ));
        }
    }

    // 1. Dedicated in-crate `*fuzz*.rs` files.
    let legacy_fuzz_map: BTreeMap<&str, usize> = budgets
        .legacy_in_crate_fuzz_file_budgets
        .iter()
        .copied()
        .collect();
    for (path, &lines) in &measured.in_crate_fuzz_files {
        let ceiling = legacy_fuzz_map
            .get(path.as_str())
            .copied()
            .unwrap_or(budgets.new_in_crate_fuzz_shim_max_lines);
        if lines > ceiling {
            violations.push(format!(
                "in-crate fuzz file `{path}` has {lines} lines (ceiling {ceiling})"
            ));
        }
    }
    for (path, _) in budgets.legacy_in_crate_fuzz_file_budgets {
        match measured.in_crate_fuzz_files.get(*path) {
            None => violations.push(format!(
                "stale `LEGACY_IN_CRATE_FUZZ_FILE_BUDGETS` entry `{path}` (file removed)"
            )),
            Some(&lines) if lines <= budgets.new_in_crate_fuzz_shim_max_lines => {
                violations.push(format!(
                    "stale `LEGACY_IN_CRATE_FUZZ_FILE_BUDGETS` entry `{path}` ({lines} <= {} lines; remove it)",
                    budgets.new_in_crate_fuzz_shim_max_lines
                ));
            }
            Some(_) => {}
        }
    }
    if measured.in_crate_fuzz_total > budgets.total_in_crate_fuzz_file_lines_budget {
        violations.push(format!(
            "total in-crate `*fuzz*.rs` lines {} exceeds budget {}",
            measured.in_crate_fuzz_total, budgets.total_in_crate_fuzz_file_lines_budget
        ));
    }

    // 2. Inline `mod fuzz_harness { ... }` blocks inside production files.
    let legacy_inline_map: BTreeMap<&str, usize> = budgets
        .legacy_inline_fuzz_mod_budgets
        .iter()
        .copied()
        .collect();
    for (path, &lines) in &measured.inline_fuzz_mods {
        let ceiling = legacy_inline_map.get(path.as_str()).copied().unwrap_or(0);
        if lines > ceiling {
            violations.push(format!(
                "inline `mod fuzz_harness` in `{path}` has {lines} lines (ceiling {ceiling})"
            ));
        }
    }
    for (path, _) in budgets.legacy_inline_fuzz_mod_budgets {
        if !measured.inline_fuzz_mods.contains_key(*path) {
            violations.push(format!(
                "stale `LEGACY_INLINE_FUZZ_MOD_BUDGETS` entry `{path}` (inline `mod fuzz_harness` removed)"
            ));
        }
    }
    if measured.inline_fuzz_total > budgets.total_inline_fuzz_mod_lines_budget {
        violations.push(format!(
            "total inline `mod fuzz_harness` lines {} exceeds budget {}",
            measured.inline_fuzz_total, budgets.total_inline_fuzz_mod_lines_budget
        ));
    }

    // 3. Embedded `#[cfg(test)]` inside in-crate `*fuzz*.rs` files.
    let legacy_cfg_test_set: BTreeSet<&str> = budgets
        .legacy_in_crate_fuzz_cfg_test_files
        .iter()
        .copied()
        .collect();
    for path in &measured.in_crate_fuzz_cfg_test_files {
        if !legacy_cfg_test_set.contains(path.as_str()) {
            violations.push(format!(
                "in-crate fuzz file `{path}` embeds `#[cfg(test)]`; put regression tests in `fuzz/seeds/` or `fuzz/src/`"
            ));
        }
    }
    for path in budgets.legacy_in_crate_fuzz_cfg_test_files {
        if !measured.in_crate_fuzz_cfg_test_files.contains(*path) {
            violations.push(format!(
                "stale `LEGACY_IN_CRATE_FUZZ_CFG_TEST_FILES` entry `{path}` (no longer embeds `#[cfg(test)]`)"
            ));
        }
    }

    // 4. Per-file ceiling inside `fuzz/fuzz_targets/`.
    let legacy_target_map: BTreeMap<&str, usize> = budgets
        .legacy_fuzz_target_file_budgets
        .iter()
        .copied()
        .collect();
    for (path, &lines) in &measured.fuzz_target_files {
        let ceiling = legacy_target_map
            .get(path.as_str())
            .copied()
            .unwrap_or(budgets.fuzz_target_file_max_lines);
        if lines > ceiling {
            violations.push(format!(
                "fuzz target file `{path}` has {lines} lines (ceiling {ceiling}; split into `fuzz_targets/<target>/main.rs` submodules)"
            ));
        }
    }
    for (path, _) in budgets.legacy_fuzz_target_file_budgets {
        match measured.fuzz_target_files.get(*path) {
            None => violations.push(format!(
                "stale `LEGACY_FUZZ_TARGET_FILE_BUDGETS` entry `{path}` (file removed)"
            )),
            Some(&lines) if lines <= budgets.fuzz_target_file_max_lines => {
                violations.push(format!(
                    "stale `LEGACY_FUZZ_TARGET_FILE_BUDGETS` entry `{path}` ({lines} <= {} lines; remove it)",
                    budgets.fuzz_target_file_max_lines
                ));
            }
            Some(_) => {}
        }
    }

    violations
}

fn print_budget_report(measured: &MeasuredLayout, budgets: &LayoutBudgets<'_>) {
    println!("// Fuzz layout budget snapshot");
    println!(
        "const TOTAL_IN_CRATE_FUZZ_FILE_LINES_BUDGET: usize = {};",
        measured.in_crate_fuzz_total
    );
    println!("const LEGACY_IN_CRATE_FUZZ_FILE_BUDGETS: &[(&str, usize)] = &[");
    for (path, &lines) in &measured.in_crate_fuzz_files {
        if lines > budgets.new_in_crate_fuzz_shim_max_lines {
            println!("    (\"{path}\", {lines}),");
        }
    }
    println!("];");
    println!(
        "const TOTAL_INLINE_FUZZ_MOD_LINES_BUDGET: usize = {};",
        measured.inline_fuzz_total
    );
    println!("const LEGACY_INLINE_FUZZ_MOD_BUDGETS: &[(&str, usize)] = &[");
    for (path, &lines) in &measured.inline_fuzz_mods {
        println!("    (\"{path}\", {lines}),");
    }
    println!("];");
    println!("const LEGACY_IN_CRATE_FUZZ_CFG_TEST_FILES: &[&str] = &[");
    for path in &measured.in_crate_fuzz_cfg_test_files {
        println!("    \"{path}\",");
    }
    println!("];");
    println!("const LEGACY_FUZZ_TARGET_FILE_BUDGETS: &[(&str, usize)] = &[");
    for (path, &lines) in &measured.fuzz_target_files {
        if lines > budgets.fuzz_target_file_max_lines {
            println!("    (\"{path}\", {lines}),");
        }
    }
    println!("];");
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
    Ok(())
}

fn rel_path_string(repo_root: &Path, path: &Path) -> Result<String, String> {
    let rel = if repo_root == Path::new(".") {
        path.strip_prefix(".").unwrap_or(path)
    } else {
        path.strip_prefix(repo_root).map_err(|_| {
            format!(
                "path `{}` is not under repository root `{}`",
                path.display(),
                repo_root.display()
            )
        })?
    };
    Ok(rel.to_string_lossy().replace('\\', "/"))
}

fn count_lines(content: &str) -> usize {
    content.bytes().filter(|&b| b == b'\n').count()
        + usize::from(!content.is_empty() && !content.ends_with('\n'))
}

fn has_cfg_test_attribute(content: &str) -> bool {
    let bytes = content.as_bytes();
    let mut i = 0;
    let mut block_comment_depth = 0usize;
    let mut line_start = true;

    while i < bytes.len() {
        let b = bytes[i];
        if block_comment_depth > 0 {
            if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
                block_comment_depth += 1;
                i += 2;
            } else if b == b'*' && bytes.get(i + 1) == Some(&b'/') {
                block_comment_depth -= 1;
                i += 2;
            } else {
                if b == b'\n' {
                    line_start = true;
                }
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            block_comment_depth = 1;
            i += 2;
            continue;
        }
        if b == b'r'
            && let Some(end) = skip_raw_string(bytes, i)
        {
            line_start = false;
            i = end;
            continue;
        }
        if b == b'"' {
            i = skip_normal_string(bytes, i);
            line_start = false;
            continue;
        }
        if b == b'\n' {
            line_start = true;
            i += 1;
            continue;
        }
        if line_start && matches!(b, b' ' | b'\t') {
            i += 1;
            continue;
        }
        if line_start
            && b == b'#'
            && let Some(rest) = content.get(i..)
            && rest.starts_with("#[cfg(test)]")
        {
            return true;
        }
        line_start = false;
        i += 1;
    }

    false
}

fn count_inline_fuzz_harness_lines(content: &str) -> usize {
    let lines: Vec<&str> = content.lines().collect();
    let mut total = 0usize;
    let mut in_mod = false;
    let mut depth = 0i64;
    let mut block_comment_depth = 0usize;

    for line in lines {
        let code = strip_line_comments_and_strings(line, &mut block_comment_depth);
        if !in_mod && is_inline_fuzz_harness_header(&code) {
            in_mod = true;
            depth = 0;
        }
        if in_mod {
            total += 1;
            for ch in code.bytes() {
                if ch == b'{' {
                    depth += 1;
                } else if ch == b'}' {
                    depth -= 1;
                }
            }
            if depth <= 0 {
                in_mod = false;
            }
        }
    }

    total
}

fn is_inline_fuzz_harness_header(code_line: &str) -> bool {
    let trimmed = code_line.trim_start();
    let rest = if let Some(after_pub) = trimmed.strip_prefix("pub") {
        let after_ws = after_pub.trim_start();
        if let Some(after_paren) = after_ws.strip_prefix('(') {
            let Some(close_idx) = after_paren.find(')') else {
                return false;
            };
            after_paren[close_idx + 1..].trim_start()
        } else {
            after_ws
        }
    } else {
        trimmed
    };
    let Some(after_mod) = rest.strip_prefix("mod") else {
        return false;
    };
    if !after_mod.starts_with(|c: char| c.is_ascii_whitespace()) {
        return false;
    }
    let Some(after_name) = after_mod.trim_start().strip_prefix("fuzz_harness") else {
        return false;
    };
    after_name.trim_start().starts_with('{')
}

fn strip_line_comments_and_strings(line: &str, block_comment_depth: &mut usize) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if *block_comment_depth > 0 {
            if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
                *block_comment_depth += 1;
                i += 2;
            } else if b == b'*' && bytes.get(i + 1) == Some(&b'/') {
                *block_comment_depth -= 1;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            break;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            *block_comment_depth = 1;
            i += 2;
            continue;
        }
        if b == b'r'
            && let Some(end) = skip_raw_string(bytes, i)
        {
            i = end;
            continue;
        }
        if b == b'"' {
            i = skip_normal_string(bytes, i);
            continue;
        }
        if b == b'\''
            && let Some(end) = skip_char_literal(bytes, i)
        {
            i = end;
            continue;
        }
        out.push(b as char);
        i += 1;
    }

    out
}

fn skip_normal_string(bytes: &[u8], start: usize) -> usize {
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return i + 1,
            _ => i += 1,
        }
    }
    bytes.len()
}

fn skip_raw_string(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    let mut hashes = 0usize;
    while i < bytes.len() && bytes[i] == b'#' {
        hashes += 1;
        i += 1;
    }
    if bytes.get(i) != Some(&b'"') {
        return None;
    }
    i += 1;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let mut matched = 0usize;
            while matched < hashes && bytes.get(i + 1 + matched) == Some(&b'#') {
                matched += 1;
            }
            if matched == hashes {
                return Some(i + 1 + hashes);
            }
        }
        i += 1;
    }
    Some(bytes.len())
}

fn skip_char_literal(bytes: &[u8], start: usize) -> Option<usize> {
    // Only skip simple `'x'` or `'\x'` literals so lifetimes like `'a` are left intact.
    if bytes.get(start + 1) == Some(&b'\\') {
        let mut i = start + 2;
        while i < bytes.len() && i <= start + 10 {
            if bytes[i] == b'\'' {
                return Some(i + 1);
            }
            i += 1;
        }
        None
    } else if bytes.get(start + 2) == Some(&b'\'') {
        Some(start + 3)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::super::TempDirGuard;
    use super::*;

    #[test]
    fn real_repo_satisfies_fuzz_layout_budgets() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let fuzz_dir = repo_root.join("fuzz");
        let measured = measure_fuzz_layout(&repo_root, &fuzz_dir, &DEFAULT_BUDGETS).unwrap();
        let violations = validate_layout(&measured, &DEFAULT_BUDGETS);
        assert!(
            violations.is_empty(),
            "fuzz layout violations:\n{}",
            violations.join("\n")
        );
    }

    #[test]
    fn detects_new_inline_mod_growth_stale_entries_cfg_test_and_target_size() {
        let guard = TempDirGuard::create("fuzz-layout-gate").unwrap();
        let root = guard.path();
        fs::create_dir_all(root.join("crates/demo/src/sub")).unwrap();
        fs::create_dir_all(root.join("fuzz/fuzz_targets")).unwrap();

        fs::write(
            root.join("crates/demo/src/prod.rs"),
            "pub fn ok() {}\n#[cfg(feature = \"__fuzz\")]\npub(crate) mod fuzz_harness {\n    pub fn f() {}\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/demo/src/sub/fuzz_harness.rs"),
            "pub fn shim() {}\n#[cfg(test)]\nmod tests {}\n",
        )
        .unwrap();
        fs::write(
            root.join("fuzz/fuzz_targets/big.rs"),
            "fn a() {}\nfn b() {}\nfn c() {}\nfn d() {}\n",
        )
        .unwrap();

        let measured = measure_fuzz_layout(root, &root.join("fuzz"), &DEFAULT_BUDGETS).unwrap();
        let strict_budgets = LayoutBudgets {
            export_root_max_lines: 10,
            export_root_files: &[],
            new_in_crate_fuzz_shim_max_lines: 2,
            total_in_crate_fuzz_file_lines_budget: 2,
            legacy_in_crate_fuzz_file_budgets: &[("crates/demo/src/missing_fuzz.rs", 99)],
            total_inline_fuzz_mod_lines_budget: 0,
            legacy_inline_fuzz_mod_budgets: &[("crates/demo/src/removed.rs", 10)],
            legacy_in_crate_fuzz_cfg_test_files: &["crates/demo/src/gone_fuzz.rs"],
            fuzz_target_file_max_lines: 3,
            legacy_fuzz_target_file_budgets: &[("fuzz/fuzz_targets/old.rs", 50)],
        };
        let violations = validate_layout(&measured, &strict_budgets);
        let joined = violations.join("\n");
        assert!(
            joined.contains("inline `mod fuzz_harness` in `crates/demo/src/prod.rs`"),
            "{joined}"
        );
        assert!(
            joined.contains(
                "stale `LEGACY_INLINE_FUZZ_MOD_BUDGETS` entry `crates/demo/src/removed.rs`"
            ),
            "{joined}"
        );
        assert!(
            joined.contains("in-crate fuzz file `crates/demo/src/sub/fuzz_harness.rs` has 3 lines"),
            "{joined}"
        );
        assert!(
            joined.contains(
                "stale `LEGACY_IN_CRATE_FUZZ_FILE_BUDGETS` entry `crates/demo/src/missing_fuzz.rs`"
            ),
            "{joined}"
        );
        assert!(joined.contains("embeds `#[cfg(test)]`"), "{joined}");
        assert!(
            joined.contains(
                "stale `LEGACY_IN_CRATE_FUZZ_CFG_TEST_FILES` entry `crates/demo/src/gone_fuzz.rs`"
            ),
            "{joined}"
        );
        assert!(
            joined.contains("fuzz target file `fuzz/fuzz_targets/big.rs` has 4 lines"),
            "{joined}"
        );
        assert!(
            joined.contains(
                "stale `LEGACY_FUZZ_TARGET_FILE_BUDGETS` entry `fuzz/fuzz_targets/old.rs`"
            ),
            "{joined}"
        );
    }

    #[test]
    fn inline_mod_counter_ignores_comments_and_strings() {
        let src = r#"
// pub(crate) mod fuzz_harness {
let s = "pub(crate) mod fuzz_harness { }";
#[cfg(feature = "__fuzz")]
pub(crate) mod fuzz_harness {
    pub fn brace_in_str() {
        let _ = "}}}";
    }
}
"#;
        assert_eq!(count_inline_fuzz_harness_lines(src), 5);
    }
}
