use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const CI_WORKFLOW_REL: &str = ".github/workflows/ci.yml";
const JUSTFILE_REL: &str = "Justfile";
const NATIVE_RUNTIMES: [&str; 3] = ["tokio", "smol", "compio"];
const CRYPTO_PROVIDERS: [&str; 2] = ["rustls-ring", "rustls-aws-lc-rs"];

pub(crate) fn run(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let mut root = PathBuf::from(".");

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            "--root" => {
                let value = args
                    .next()
                    .filter(|val| !val.is_empty())
                    .ok_or_else(|| "flag `--root` requires a non-empty path".to_owned())?;
                root = PathBuf::from(value);
            }
            other => {
                return Err(format!(
                    "unknown argument `{other}` (run `--help` for usage)"
                ));
            }
        }
    }

    let summary = check_repo_ci_symmetry(&root)?;
    println!(
        "verified CI/Justfile runtime symmetry ({} isolated combos per runtime, {} no-runtime, {} test profiles)",
        summary.isolated_combos_per_runtime, summary.no_runtime_combos, summary.test_profiles
    );
    Ok(())
}

fn print_help() {
    eprintln!(
        "\
Usage: cargo xtask check-ci-symmetry [--root <PATH>]

Verify that `.github/workflows/ci.yml` and `Justfile` keep isolated clippy
checks and isolated single-runtime test profiles symmetric across `tokio`,
`smol`, and `compio`."
    );
}

#[derive(Debug, PartialEq, Eq)]
struct SymmetrySummary {
    isolated_combos_per_runtime: usize,
    no_runtime_combos: usize,
    test_profiles: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ClippyCommand {
    no_default_features: bool,
    lib_only: bool,
    all_targets: bool,
    features: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CiShardCommand {
    shard: String,
    command: ClippyCommand,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TestProfile {
    name: String,
    features: BTreeSet<String>,
}

struct TestMatrixSnapshot {
    ci_profiles: Vec<TestProfile>,
    just_test_profiles: Vec<BTreeSet<String>>,
    just_matrix_profiles: Vec<BTreeSet<String>>,
    just_baseline_profiles: Vec<BTreeSet<String>>,
    ci_parity_profiles: Vec<BTreeSet<String>>,
    ci_parity_commands: Vec<String>,
    just_baseline_commands: Vec<String>,
}

fn check_repo_ci_symmetry(root: &Path) -> Result<SymmetrySummary, String> {
    let ci_path = root.join(CI_WORKFLOW_REL);
    let just_path = root.join(JUSTFILE_REL);

    let ci_content = fs::read_to_string(&ci_path)
        .map_err(|err| format!("failed to read `{}`: {err}", ci_path.display()))?;
    let just_content = fs::read_to_string(&just_path)
        .map_err(|err| format!("failed to read `{}`: {err}", just_path.display()))?;

    verify_ci_and_justfile(&ci_content, &just_content)
}

fn verify_ci_and_justfile(ci_yaml: &str, justfile: &str) -> Result<SymmetrySummary, String> {
    let mut violations = Vec::new();

    let ci_isolated = parse_ci_clippy_isolated(ci_yaml)?;
    let just_clippy = parse_just_clippy(justfile)?;

    let (isolated_combos_per_runtime, no_runtime_combos) =
        verify_isolated_clippy(&ci_isolated, &just_clippy, &mut violations);

    let just_vars = parse_just_variables(justfile);
    let ci_parity_lines = extract_yaml_job_lines(ci_yaml, "test-matrix-parity");
    let ci_parity_commands = join_shell_continuations(&ci_parity_lines);
    let just_baseline_lines = extract_just_recipe_lines(justfile, "check-test-matrix-baseline");
    let just_baseline_commands = join_shell_continuations(&just_baseline_lines);

    let snapshot = TestMatrixSnapshot {
        ci_profiles: parse_ci_test_matrix(ci_yaml)?,
        just_test_profiles: parse_just_recipe_features(justfile, "test-all", &just_vars)?,
        just_matrix_profiles: parse_just_recipe_features(
            justfile,
            "check-test-matrix-all",
            &just_vars,
        )?,
        just_baseline_profiles: parse_just_recipe_features(
            justfile,
            "check-test-matrix-baseline",
            &just_vars,
        )?,
        ci_parity_profiles: parse_ci_parity_profiles(ci_yaml)?,
        ci_parity_commands,
        just_baseline_commands,
    };

    verify_test_matrix(&snapshot, &mut violations);

    if violations.is_empty() {
        Ok(SymmetrySummary {
            isolated_combos_per_runtime,
            no_runtime_combos,
            test_profiles: snapshot.ci_profiles.len(),
        })
    } else {
        Err(format!(
            "CI runtime symmetry check failed with {} violation(s):\n  - {}",
            violations.len(),
            violations.join("\n  - ")
        ))
    }
}

fn verify_isolated_clippy(
    ci_isolated: &[CiShardCommand],
    just_clippy: &[ClippyCommand],
    violations: &mut Vec<String>,
) -> (usize, usize) {
    if ci_isolated.is_empty() {
        violations.push(format!(
            "`{CI_WORKFLOW_REL}` `clippy-isolated` has no `cargo clippy -p aioduct` commands"
        ));
    }
    if just_clippy.is_empty() {
        violations.push(format!(
            "`{JUSTFILE_REL}` `clippy` recipe has no `cargo clippy -p aioduct` commands"
        ));
    }

    let mut ci_set: BTreeSet<&ClippyCommand> = BTreeSet::new();
    for entry in ci_isolated {
        if !ci_set.insert(&entry.command) {
            violations.push(format!(
                "`{CI_WORKFLOW_REL}` `clippy-isolated` duplicates command `{}`",
                format_clippy_command(&entry.command)
            ));
        }
    }

    let mut just_set: BTreeSet<&ClippyCommand> = BTreeSet::new();
    for cmd in just_clippy {
        if !just_set.insert(cmd) {
            violations.push(format!(
                "`{JUSTFILE_REL}` `clippy` duplicates command `{}`",
                format_clippy_command(cmd)
            ));
        }
    }

    for only_ci in ci_set.difference(&just_set) {
        violations.push(format!(
            "`{CI_WORKFLOW_REL}` `clippy-isolated` command missing from `{JUSTFILE_REL}` `clippy`: `{}`",
            format_clippy_command(only_ci)
        ));
    }
    for only_just in just_set.difference(&ci_set) {
        violations.push(format!(
            "`{JUSTFILE_REL}` `clippy` command missing from `{CI_WORKFLOW_REL}` `clippy-isolated`: `{}`",
            format_clippy_command(only_just)
        ));
    }

    let mut by_runtime: BTreeMap<&str, BTreeSet<ClippyCommand>> = BTreeMap::new();
    for rt in NATIVE_RUNTIMES {
        by_runtime.insert(rt, BTreeSet::new());
    }
    let mut crypto_seen = BTreeSet::new();
    let mut no_runtime_combos = 0usize;

    for entry in ci_isolated {
        let runtimes: Vec<&str> = NATIVE_RUNTIMES
            .into_iter()
            .filter(|rt| entry.command.features.contains(*rt))
            .collect();

        if entry.command.features.contains("__internal-no-runtime") {
            no_runtime_combos += 1;
            if !runtimes.is_empty() {
                violations.push(format!(
                    "`{CI_WORKFLOW_REL}` shard `{}` mixes `__internal-no-runtime` with runtime(s) [{}]",
                    entry.shard,
                    runtimes.join(", ")
                ));
            }
            if NATIVE_RUNTIMES
                .iter()
                .any(|rt| shard_targets_runtime(&entry.shard, rt))
            {
                violations.push(format!(
                    "`{CI_WORKFLOW_REL}` shard `{}` must not bundle `__internal-no-runtime` inside a runtime shard",
                    entry.shard
                ));
            }
            continue;
        }

        match runtimes.as_slice() {
            [] => {
                violations.push(format!(
                    "`{CI_WORKFLOW_REL}` `clippy-isolated` shard `{}` enables no native runtime and no `__internal-no-runtime`: `{}`",
                    entry.shard,
                    format_clippy_command(&entry.command)
                ));
            }
            [rt] => {
                for other_rt in NATIVE_RUNTIMES {
                    if other_rt != *rt && shard_targets_runtime(&entry.shard, other_rt) {
                        violations.push(format!(
                            "`{CI_WORKFLOW_REL}` shard `{}` runs `{rt}` command `{}`",
                            entry.shard,
                            format_clippy_command(&entry.command)
                        ));
                    }
                }
                for provider in CRYPTO_PROVIDERS {
                    if entry.command.features.contains(provider) {
                        crypto_seen.insert(provider);
                    }
                }
                let normalized = normalize_isolated_command(&entry.command, rt);
                if let Some(slot) = by_runtime.get_mut(rt) {
                    slot.insert(normalized);
                }
            }
            many => {
                violations.push(format!(
                    "`{CI_WORKFLOW_REL}` `clippy-isolated` shard `{}` must isolate a single runtime, found [{}]: `{}`",
                    entry.shard,
                    many.join(", "),
                    format_clippy_command(&entry.command)
                ));
            }
        }
    }

    if no_runtime_combos == 0 {
        violations.push(format!(
            "`{CI_WORKFLOW_REL}` `clippy-isolated` has no `__internal-no-runtime` checks"
        ));
    }

    for provider in CRYPTO_PROVIDERS {
        if !crypto_seen.contains(provider) {
            violations.push(format!(
                "`{CI_WORKFLOW_REL}` `clippy-isolated` does not exercise crypto provider `{provider}`"
            ));
        }
    }

    let union: BTreeSet<&ClippyCommand> = by_runtime.values().flat_map(BTreeSet::iter).collect();
    if union.is_empty() {
        violations.push(format!(
            "`{CI_WORKFLOW_REL}` `clippy-isolated` has no single-runtime checks"
        ));
    }

    for rt in NATIVE_RUNTIMES {
        let present = &by_runtime[rt];
        let missing: Vec<String> = union
            .iter()
            .copied()
            .filter(|cmd| !present.contains(*cmd))
            .map(format_clippy_command)
            .collect();
        if !missing.is_empty() {
            violations.push(format!(
                "`{CI_WORKFLOW_REL}` `clippy-isolated` runtime `{rt}` is missing isolated check(s) run for other runtimes: [{}]",
                missing.join("; ")
            ));
        }
    }

    (union.len(), no_runtime_combos)
}

fn verify_test_matrix(snapshot: &TestMatrixSnapshot, violations: &mut Vec<String>) {
    let ci_profiles = &snapshot.ci_profiles;
    if ci_profiles.is_empty() {
        violations.push(format!(
            "`{CI_WORKFLOW_REL}` `test` job defines no matrix feature profiles"
        ));
        return;
    }

    let full_profiles: Vec<&TestProfile> = ci_profiles
        .iter()
        .filter(|profile| {
            NATIVE_RUNTIMES
                .iter()
                .all(|rt| profile.features.contains(*rt))
        })
        .collect();

    if full_profiles.is_empty() {
        violations.push(format!(
            "`{CI_WORKFLOW_REL}` `test` matrix must include at least one all-runtime profile"
        ));
        return;
    }

    for provider in CRYPTO_PROVIDERS {
        if !full_profiles
            .iter()
            .any(|profile| profile.features.contains(provider))
        {
            violations.push(format!(
                "`{CI_WORKFLOW_REL}` `test` matrix is missing an all-runtime profile for `{provider}`"
            ));
        }
    }

    let expected_non_runtime = strip_runtime_and_crypto(&full_profiles[0].features);
    for profile in &full_profiles[1..] {
        let actual = strip_runtime_and_crypto(&profile.features);
        if actual != expected_non_runtime {
            violations.push(format!(
                "`{CI_WORKFLOW_REL}` `test` all-runtime profile `{}` differs from `{}` on non-runtime features",
                profile.name, full_profiles[0].name
            ));
        }
    }

    for isolated_rt in ["smol", "compio"] {
        let isolated: Vec<&TestProfile> = ci_profiles
            .iter()
            .filter(|profile| {
                profile.features.contains(isolated_rt)
                    && NATIVE_RUNTIMES
                        .iter()
                        .all(|rt| *rt == isolated_rt || !profile.features.contains(*rt))
            })
            .collect();

        if isolated.is_empty() {
            violations.push(format!(
                "`{CI_WORKFLOW_REL}` `test` matrix must include an isolated `{isolated_rt}` profile (without `tokio`)"
            ));
            continue;
        }

        for profile in isolated {
            let actual = strip_runtime_and_crypto(&profile.features);
            let missing: Vec<&str> = expected_non_runtime
                .difference(&actual)
                .map(String::as_str)
                .collect();
            let extra: Vec<&str> = actual
                .difference(&expected_non_runtime)
                .map(String::as_str)
                .collect();
            if !missing.is_empty() {
                violations.push(format!(
                    "`{CI_WORKFLOW_REL}` isolated `{isolated_rt}` test profile `{}` is missing full-profile feature(s): [{}]",
                    profile.name,
                    missing.join(", ")
                ));
            }
            if !extra.is_empty() {
                violations.push(format!(
                    "`{CI_WORKFLOW_REL}` isolated `{isolated_rt}` test profile `{}` has unexpected feature(s) absent from all-runtime profile: [{}]",
                    profile.name,
                    extra.join(", ")
                ));
            }
        }
    }

    let ci_feature_sets: BTreeSet<&BTreeSet<String>> = ci_profiles
        .iter()
        .map(|profile| &profile.features)
        .collect();
    let just_test_set: BTreeSet<&BTreeSet<String>> = snapshot.just_test_profiles.iter().collect();
    let just_matrix_set: BTreeSet<&BTreeSet<String>> =
        snapshot.just_matrix_profiles.iter().collect();
    let just_baseline_set: BTreeSet<&BTreeSet<String>> =
        snapshot.just_baseline_profiles.iter().collect();
    let ci_parity_set: BTreeSet<&BTreeSet<String>> = snapshot.ci_parity_profiles.iter().collect();

    if just_test_set != ci_feature_sets {
        violations.push(format!(
            "`{JUSTFILE_REL}` `test-all` feature profiles do not match `{CI_WORKFLOW_REL}` `test` matrix"
        ));
    }
    if just_matrix_set != ci_feature_sets {
        violations.push(format!(
            "`{JUSTFILE_REL}` `check-test-matrix-all` feature profiles do not match `{CI_WORKFLOW_REL}` `test` matrix"
        ));
    }
    if just_baseline_set != ci_feature_sets {
        violations.push(format!(
            "`{JUSTFILE_REL}` `check-test-matrix-baseline` feature profiles do not match `{CI_WORKFLOW_REL}` `test` matrix"
        ));
    }
    if ci_parity_set != ci_feature_sets {
        violations.push(format!(
            "`{CI_WORKFLOW_REL}` `test-matrix-parity` does not cover the exact same feature profiles as `test`"
        ));
    }

    if !has_active_tokio_budget_invocation(&snapshot.ci_parity_commands) {
        violations.push(format!(
            "`{CI_WORKFLOW_REL}` `test-matrix-parity` must invoke `--check-tokio-budget`"
        ));
    }
    if !has_active_tokio_budget_invocation(&snapshot.just_baseline_commands) {
        violations.push(format!(
            "`{JUSTFILE_REL}` `check-test-matrix-baseline` must invoke `--check-tokio-budget`"
        ));
    }
}

fn has_active_tokio_budget_invocation(commands: &[String]) -> bool {
    commands.iter().any(|cmd| {
        let tokens: Vec<&str> = cmd.split_whitespace().collect();
        tokens.contains(&"check-test-matrix") && tokens.contains(&"--check-tokio-budget")
    })
}

fn shard_targets_runtime(shard: &str, runtime: &str) -> bool {
    shard == runtime
        || shard
            .strip_prefix(runtime)
            .is_some_and(|rest| rest.starts_with('-'))
}

fn normalize_isolated_command(cmd: &ClippyCommand, runtime: &str) -> ClippyCommand {
    let features = cmd
        .features
        .iter()
        .filter(|feat| feat.as_str() != runtime)
        .map(|feat| {
            if CRYPTO_PROVIDERS.contains(&feat.as_str()) {
                "<crypto>".to_owned()
            } else {
                feat.clone()
            }
        })
        .collect();
    ClippyCommand {
        no_default_features: cmd.no_default_features,
        lib_only: cmd.lib_only,
        all_targets: cmd.all_targets,
        features,
    }
}

fn strip_runtime_and_crypto(features: &BTreeSet<String>) -> BTreeSet<String> {
    features
        .iter()
        .filter(|feat| {
            !NATIVE_RUNTIMES.contains(&feat.as_str()) && !CRYPTO_PROVIDERS.contains(&feat.as_str())
        })
        .cloned()
        .collect()
}

fn format_feature_set(features: &BTreeSet<String>) -> String {
    if features.is_empty() {
        "<runtime-only>".to_owned()
    } else {
        features
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(",")
    }
}

fn format_clippy_command(cmd: &ClippyCommand) -> String {
    let mut parts = vec!["cargo clippy -p aioduct".to_owned()];
    if cmd.lib_only {
        parts.push("--lib".to_owned());
    }
    if cmd.no_default_features {
        parts.push("--no-default-features".to_owned());
    }
    parts.push("--features".to_owned());
    parts.push(format_feature_set(&cmd.features));
    if cmd.all_targets {
        parts.push("--all-targets".to_owned());
    }
    parts.join(" ")
}

fn join_shell_continuations(lines: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();

    for raw_line in lines {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            if !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
            continue;
        }
        let (chunk, continues) = match trimmed.strip_suffix('\\') {
            Some(prefix) => (prefix.trim_end(), true),
            None => (trimmed, false),
        };
        if !chunk.is_empty() {
            if !current.is_empty() {
                current.push(' ');
            }
            current.push_str(chunk);
        }
        if !continues && !current.is_empty() {
            out.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        out.push(current);
    }

    out
}

fn is_yaml_run_block_header(trimmed: &str) -> bool {
    matches!(trimmed, "run: |" | "run: |-" | "run: |+")
}

fn parse_ci_clippy_isolated(yaml: &str) -> Result<Vec<CiShardCommand>, String> {
    let lines = extract_yaml_job_lines(yaml, "clippy-isolated");
    if lines.is_empty() {
        return Err(format!(
            "could not find `clippy-isolated` job in `{CI_WORKFLOW_REL}`"
        ));
    }

    let mut out = Vec::new();
    let mut current_shard: Option<String> = None;
    let mut run_block_indent: Option<usize> = None;
    let mut block_lines: Vec<&str> = Vec::new();

    let flush_block = |shard: &Option<String>,
                       block_lines: &mut Vec<&str>,
                       out: &mut Vec<CiShardCommand>|
     -> Result<(), String> {
        let shard_name = shard.clone().unwrap_or_else(|| "<unknown>".to_owned());
        for command_line in join_shell_continuations(block_lines) {
            if command_line.starts_with("cargo clippy ")
                && let Some(cmd) = parse_clippy_line(&command_line)?
            {
                out.push(CiShardCommand {
                    shard: shard_name.clone(),
                    command: cmd,
                });
            }
        }
        block_lines.clear();
        Ok(())
    };

    for raw_line in lines {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = leading_spaces(raw_line);

        if let Some(block_indent) = run_block_indent {
            if indent <= block_indent {
                flush_block(&current_shard, &mut block_lines, &mut out)?;
                run_block_indent = None;
            } else {
                block_lines.push(raw_line);
                continue;
            }
        }

        if trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("- shard:") {
            current_shard = Some(unquote(rest.trim()).to_owned());
            continue;
        }
        if is_yaml_run_block_header(trimmed) && current_shard.is_some() {
            run_block_indent = Some(indent);
        }
    }

    if run_block_indent.is_some() {
        flush_block(&current_shard, &mut block_lines, &mut out)?;
    }

    Ok(out)
}

fn parse_just_clippy(justfile: &str) -> Result<Vec<ClippyCommand>, String> {
    let lines = extract_just_recipe_lines(justfile, "clippy");
    let mut out = Vec::new();
    for command_line in join_shell_continuations(&lines) {
        if command_line.starts_with("cargo clippy ")
            && let Some(cmd) = parse_clippy_line(&command_line)?
        {
            out.push(cmd);
        }
    }
    Ok(out)
}

fn parse_clippy_line(line: &str) -> Result<Option<ClippyCommand>, String> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 4 || tokens[0] != "cargo" || tokens[1] != "clippy" {
        return Ok(None);
    }

    let mut package: Option<&str> = None;
    let mut no_default_features = false;
    let mut lib_only = false;
    let mut all_targets = false;
    let mut features_csv: Option<&str> = None;

    let mut i = 2;
    while i < tokens.len() {
        match tokens[i] {
            "--" => break,
            "-p" | "--package" => {
                package = tokens.get(i + 1).copied().map(unquote);
                i += 2;
            }
            "--no-default-features" => {
                no_default_features = true;
                i += 1;
            }
            "--lib" => {
                lib_only = true;
                i += 1;
            }
            "--all-targets" => {
                all_targets = true;
                i += 1;
            }
            "--features" => {
                features_csv = tokens.get(i + 1).copied().map(unquote);
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }

    if package != Some("aioduct") {
        return Ok(None);
    }
    let Some(csv) = features_csv else {
        return Err(format!("clippy command missing `--features`: `{line}`"));
    };

    Ok(Some(ClippyCommand {
        no_default_features,
        lib_only,
        all_targets,
        features: split_features(csv),
    }))
}

fn parse_ci_test_matrix(yaml: &str) -> Result<Vec<TestProfile>, String> {
    let lines = extract_yaml_job_lines(yaml, "test");
    if lines.is_empty() {
        return Err(format!("could not find `test` job in `{CI_WORKFLOW_REL}`"));
    }

    let mut out = Vec::new();
    let mut current_name: Option<String> = None;
    let mut in_matrix = false;
    let mut matrix_indent = 0usize;

    for raw_line in lines {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = leading_spaces(raw_line);

        if trimmed == "matrix:" {
            in_matrix = true;
            matrix_indent = indent;
            continue;
        }
        if in_matrix && indent <= matrix_indent {
            break;
        }
        if !in_matrix {
            continue;
        }

        if let Some(rest) = trimmed
            .strip_prefix("- profile:")
            .or_else(|| trimmed.strip_prefix("- crypto:"))
        {
            current_name = Some(unquote(rest.trim()).to_owned());
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("features:")
            && let Some(name) = current_name.take()
        {
            out.push(TestProfile {
                name,
                features: split_features(unquote(rest.trim())),
            });
        }
    }

    Ok(out)
}

fn parse_ci_parity_profiles(yaml: &str) -> Result<Vec<BTreeSet<String>>, String> {
    let lines = extract_yaml_job_lines(yaml, "test-matrix-parity");
    if lines.is_empty() {
        return Err(format!(
            "could not find `test-matrix-parity` job in `{CI_WORKFLOW_REL}`"
        ));
    }

    let mut vars: BTreeMap<String, String> = BTreeMap::new();
    let mut raw_tokens: Vec<String> = Vec::new();

    for logical_line in join_shell_continuations(&lines) {
        if let Some((lhs, rhs)) = logical_line.split_once('=')
            && !lhs.contains(' ')
            && !lhs.starts_with('-')
            && lhs.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            vars.insert(lhs.to_owned(), unquote(rhs.trim()).to_owned());
            continue;
        }
        let parts: Vec<&str> = logical_line.split_whitespace().collect();
        for window in parts.windows(2) {
            if matches!(window[0], "--features" | "--baseline-features") {
                raw_tokens.push(unquote(window[1]).to_owned());
            }
        }
    }

    let mut out = Vec::new();
    for token in raw_tokens {
        let expanded = expand_shell_vars(&token, &vars)?;
        out.push(split_features(&expanded));
    }
    Ok(out)
}

fn parse_just_variables(justfile: &str) -> BTreeMap<String, String> {
    let mut vars = BTreeMap::new();
    for raw_line in justfile.lines() {
        if raw_line.starts_with(' ') || raw_line.starts_with('\t') {
            continue;
        }
        let trimmed = raw_line.trim();
        if let Some((name, rhs)) = trimmed.split_once(":=") {
            let key = name.trim();
            let val = unquote(rhs.trim());
            if !key.is_empty() {
                vars.insert(key.to_owned(), val.to_owned());
            }
        }
    }
    vars
}

fn parse_just_recipe_features(
    justfile: &str,
    recipe: &str,
    vars: &BTreeMap<String, String>,
) -> Result<Vec<BTreeSet<String>>, String> {
    let lines = extract_just_recipe_lines(justfile, recipe);
    if lines.is_empty() {
        return Err(format!(
            "could not find `{recipe}` recipe in `{JUSTFILE_REL}`"
        ));
    }

    let mut out = Vec::new();
    for logical_line in join_shell_continuations(&lines) {
        for flag in ["--features ", "--baseline-features "] {
            let mut cursor = logical_line.as_str();
            while let Some(idx) = cursor.find(flag) {
                let rest = cursor[idx + flag.len()..].trim_start();
                let (raw_value, remaining) = extract_just_feature_arg(rest);
                let expanded = expand_just_vars(raw_value, vars)?;
                out.push(split_features(&expanded));
                cursor = remaining;
            }
        }
    }
    Ok(out)
}

fn extract_just_feature_arg(rest: &str) -> (&str, &str) {
    if let Some(after_quote) = rest.strip_prefix('"')
        && let Some(end) = after_quote.find('"')
    {
        return (&after_quote[..end], &after_quote[end + 1..]);
    }
    if rest.starts_with("{{")
        && let Some(end) = rest.find("}}")
    {
        let split_at = end + 2;
        return (&rest[..split_at], &rest[split_at..]);
    }
    match rest.find(char::is_whitespace) {
        Some(end) => (&rest[..end], &rest[end..]),
        None => (rest, ""),
    }
}

fn expand_just_vars(raw: &str, vars: &BTreeMap<String, String>) -> Result<String, String> {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed
        .strip_prefix("{{")
        .and_then(|s| s.strip_suffix("}}"))
    {
        let key = inner.trim();
        return vars.get(key).cloned().ok_or_else(|| {
            format!("undefined Justfile variable `{key}` referenced in `--features`")
        });
    }
    Ok(trimmed.to_owned())
}

fn expand_shell_vars(raw: &str, vars: &BTreeMap<String, String>) -> Result<String, String> {
    if let Some(inner) = raw.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
        return vars
            .get(inner)
            .cloned()
            .ok_or_else(|| format!("undefined shell variable `{inner}` in `test-matrix-parity`"));
    }
    Ok(raw.to_owned())
}

fn extract_yaml_job_lines<'a>(yaml: &'a str, job_name: &str) -> Vec<&'a str> {
    let header = format!("{job_name}:");
    let mut in_jobs = false;
    let mut in_target = false;
    let mut out = Vec::new();

    for line in yaml.lines() {
        let trimmed = line.trim();
        let indent = leading_spaces(line);

        if indent == 0 && !trimmed.is_empty() && !trimmed.starts_with('#') {
            if in_target {
                break;
            }
            in_jobs = trimmed == "jobs:";
            continue;
        }
        if !in_jobs {
            continue;
        }
        if indent == 2 && !trimmed.is_empty() && !trimmed.starts_with('#') {
            if in_target {
                break;
            }
            if trimmed == header {
                in_target = true;
            }
            continue;
        }
        if in_target {
            out.push(line);
        }
    }

    out
}

fn extract_just_recipe_lines<'a>(justfile: &'a str, recipe: &str) -> Vec<&'a str> {
    let mut in_recipe = false;
    let mut out = Vec::new();

    for line in justfile.lines() {
        if !in_recipe {
            if !line.starts_with(' ')
                && !line.starts_with('\t')
                && !line.contains(":=")
                && line.contains(':')
                && line
                    .strip_prefix(recipe)
                    .is_some_and(|rest| rest.starts_with(':') || rest.starts_with(' '))
            {
                in_recipe = true;
            }
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') || line.trim().is_empty() {
            out.push(line);
        } else {
            break;
        }
    }

    out
}

fn leading_spaces(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

fn unquote(raw: &str) -> &str {
    raw.trim()
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| {
            raw.trim()
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
        })
        .unwrap_or_else(|| raw.trim())
}

fn split_features(csv: &str) -> BTreeSet<String> {
    csv.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_CI: &str = r#"
jobs:
  clippy-isolated:
    strategy:
      matrix:
        include:
          - shard: no-runtime
            run: |
              cargo clippy -p aioduct --lib --no-default-features --features __internal-no-runtime -- -D warnings
          - shard: tokio-core
            run: |
              cargo clippy -p aioduct --features tokio --all-targets -- -D warnings
              cargo clippy -p aioduct --features tokio,rustls,rustls-ring --all-targets -- -D warnings
          - shard: smol-core
            run: |
              cargo clippy -p aioduct --features smol --all-targets -- -D warnings
              cargo clippy -p aioduct --features smol,rustls,rustls-ring --all-targets -- -D warnings
          - shard: compio-core
            run: |-
              cargo clippy -p aioduct --features compio \
                --all-targets -- -D warnings
              cargo clippy -p aioduct --features compio,rustls,rustls-aws-lc-rs --all-targets -- -D warnings

  test:
    strategy:
      matrix:
        include:
          - profile: ring
            features: "json,rustls,rustls-ring,tokio,smol,compio,http3"
          - profile: aws-lc-rs
            features: "json,rustls,rustls-aws-lc-rs,tokio,smol,compio,http3"
          - profile: smol-ring
            features: "json,rustls,rustls-ring,smol,http3"
          - profile: compio-aws-lc-rs
            features: "json,rustls,rustls-aws-lc-rs,compio,http3"

  test-matrix-parity:
    steps:
      - run: |
          ring="json,rustls,rustls-ring,tokio,smol,compio,http3"
          aws_lc_rs="json,rustls,rustls-aws-lc-rs,tokio,smol,compio,http3"
          smol_ring="json,rustls,rustls-ring,smol,http3"
          compio_aws_lc_rs="json,rustls,rustls-aws-lc-rs,compio,http3"
          .ci-bin/xtask check-test-matrix --features \
            "${aws_lc_rs}" --baseline-features "${ring}"
          .ci-bin/xtask check-test-matrix --features "${smol_ring}" --baseline-features "${ring}"
          .ci-bin/xtask check-test-matrix --features "${compio_aws_lc_rs}" --baseline-features "${ring}"
          .ci-bin/xtask check-test-matrix --features "${ring}" --check-tokio-budget --isolated-json smol.json --isolated-json compio.json
"#;

    const SAMPLE_JUSTFILE: &str = r#"
all_features_ring := "json,rustls,rustls-ring,tokio,smol,compio,http3"
all_features_aws_lc_rs := "json,rustls,rustls-aws-lc-rs,tokio,smol,compio,http3"
smol_features_ring := "json,rustls,rustls-ring,smol,http3"
compio_features_aws_lc_rs := "json,rustls,rustls-aws-lc-rs,compio,http3"

clippy:
    cargo clippy -p aioduct --lib --no-default-features --features __internal-no-runtime -- -D warnings
    cargo clippy -p aioduct --features tokio --all-targets -- -D warnings
    cargo clippy -p aioduct --features tokio,rustls,rustls-ring --all-targets -- -D warnings
    cargo clippy -p aioduct --features smol --all-targets -- -D warnings
    cargo clippy -p aioduct --features smol,rustls,rustls-ring --all-targets -- -D warnings
    cargo clippy -p aioduct --features compio --all-targets -- -D warnings
    cargo clippy -p aioduct --features compio,rustls,rustls-aws-lc-rs --all-targets -- -D warnings

test-all:
    # comment with --features ignored_comment_feature
    cargo nextest run -p aioduct --features {{ all_features_ring }}
    cargo nextest run -p aioduct --features {{ all_features_aws_lc_rs }}
    cargo nextest run -p aioduct --features {{ smol_features_ring }}
    cargo nextest run -p aioduct --features {{ compio_features_aws_lc_rs }}

check-test-matrix-baseline dir:
    cargo xtask check-test-matrix --features {{ all_features_aws_lc_rs }} --baseline-features {{ all_features_ring }}
    cargo xtask check-test-matrix --features {{ smol_features_ring }} --baseline-features {{ all_features_ring }}
    cargo xtask check-test-matrix --features {{ compio_features_aws_lc_rs }} --baseline-features {{ all_features_ring }}
    cargo xtask check-test-matrix --features {{ all_features_ring }} --check-tokio-budget --isolated-json smol.json --isolated-json compio.json

check-test-matrix-all:
    cargo xtask check-test-matrix --features "{{ all_features_ring }}" --write-json a.json
    cargo xtask check-test-matrix --features "{{ all_features_aws_lc_rs }}" --write-json b.json
    cargo xtask check-test-matrix --features "{{ smol_features_ring }}" --write-json c.json
    cargo xtask check-test-matrix --features "{{ compio_features_aws_lc_rs }}" --write-json d.json
"#;

    #[test]
    fn accepts_symmetric_ci_and_justfile() {
        let summary = verify_ci_and_justfile(SAMPLE_CI, SAMPLE_JUSTFILE).unwrap();
        assert_eq!(
            summary,
            SymmetrySummary {
                isolated_combos_per_runtime: 2,
                no_runtime_combos: 1,
                test_profiles: 4,
            }
        );
    }

    #[test]
    fn rejects_tokio_biased_clippy_isolated() {
        let skewed_ci = SAMPLE_CI.replace(
            "cargo clippy -p aioduct --features tokio,rustls,rustls-ring --all-targets -- -D warnings",
            "cargo clippy -p aioduct --features tokio,rustls,rustls-ring --all-targets -- -D warnings\n              cargo clippy -p aioduct --features tokio,json --all-targets -- -D warnings",
        );
        let skewed_just = SAMPLE_JUSTFILE.replace(
            "cargo clippy -p aioduct --features tokio,rustls,rustls-ring --all-targets -- -D warnings",
            "cargo clippy -p aioduct --features tokio,rustls,rustls-ring --all-targets -- -D warnings\n    cargo clippy -p aioduct --features tokio,json --all-targets -- -D warnings",
        );

        let err = verify_ci_and_justfile(&skewed_ci, &skewed_just).unwrap_err();
        assert!(err.contains("runtime `smol` is missing"), "{err}");
        assert!(err.contains("runtime `compio` is missing"), "{err}");
        assert!(err.contains("json"), "{err}");
    }

    #[test]
    fn rejects_target_scope_drift_across_runtimes_and_justfile() {
        // Switching `smol` from `--all-targets` to `--lib` must fail cross-runtime symmetry.
        let lib_only_ci = SAMPLE_CI.replace(
            "cargo clippy -p aioduct --features smol --all-targets -- -D warnings",
            "cargo clippy -p aioduct --lib --features smol -- -D warnings",
        );
        let lib_only_just = SAMPLE_JUSTFILE.replace(
            "cargo clippy -p aioduct --features smol --all-targets -- -D warnings",
            "cargo clippy -p aioduct --lib --features smol -- -D warnings",
        );
        let err = verify_ci_and_justfile(&lib_only_ci, &lib_only_just).unwrap_err();
        assert!(err.contains("runtime `smol` is missing"), "{err}");
        assert!(err.contains("--all-targets"), "{err}");

        // Dropping `--all-targets` only in Justfile must fail CI/Justfile sync.
        let dropped_flag_just = SAMPLE_JUSTFILE.replace(
            "cargo clippy -p aioduct --features smol --all-targets -- -D warnings",
            "cargo clippy -p aioduct --features smol -- -D warnings",
        );
        let err = verify_ci_and_justfile(SAMPLE_CI, &dropped_flag_just).unwrap_err();
        assert!(err.contains("missing from `Justfile` `clippy`"), "{err}");
    }

    #[test]
    fn rejects_no_runtime_bundled_in_tokio_shard() {
        let bad_ci = SAMPLE_CI.replace("- shard: no-runtime", "- shard: tokio-misc");
        let err = verify_ci_and_justfile(&bad_ci, SAMPLE_JUSTFILE).unwrap_err();
        assert!(
            err.contains("must not bundle `__internal-no-runtime` inside a runtime shard"),
            "{err}"
        );
    }

    #[test]
    fn rejects_stripped_isolated_runtime_test_profile() {
        let stripped_ci = SAMPLE_CI.replace(
            "features: \"json,rustls,rustls-ring,smol,http3\"",
            "features: \"rustls,rustls-ring,smol\"",
        );
        let err = verify_ci_and_justfile(&stripped_ci, SAMPLE_JUSTFILE).unwrap_err();
        assert!(
            err.contains(
                "isolated `smol` test profile `smol-ring` is missing full-profile feature(s)"
            ),
            "{err}"
        );
        assert!(err.contains("http3"), "{err}");
        assert!(err.contains("json"), "{err}");
    }

    #[test]
    fn rejects_ci_and_justfile_clippy_drift() {
        let drifted_just = SAMPLE_JUSTFILE.replace(
            "    cargo clippy -p aioduct --features smol,rustls,rustls-ring --all-targets -- -D warnings\n",
            "",
        );
        let err = verify_ci_and_justfile(SAMPLE_CI, &drifted_just).unwrap_err();
        assert!(err.contains("missing from `Justfile` `clippy`"), "{err}");
    }

    #[test]
    fn rejects_missing_or_commented_out_tokio_budget_check() {
        let commented_ci = SAMPLE_CI.replace(
            "          .ci-bin/xtask check-test-matrix --features \"${ring}\" --check-tokio-budget --isolated-json smol.json --isolated-json compio.json",
            "          # .ci-bin/xtask check-test-matrix --features \"${ring}\" --check-tokio-budget --isolated-json smol.json --isolated-json compio.json",
        );
        let err = verify_ci_and_justfile(&commented_ci, SAMPLE_JUSTFILE).unwrap_err();
        assert!(err.contains("--check-tokio-budget"), "{err}");
    }

    #[test]
    fn extracts_quoted_utf8_just_feature_args_without_panicking() {
        let (val, rest) = extract_just_feature_arg("\"αβ\" --write-json out.json");
        assert_eq!(val, "αβ");
        assert_eq!(rest, " --write-json out.json");
    }

    #[test]
    fn real_repo_ci_and_justfile_are_symmetric() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        check_repo_ci_symmetry(repo_root).unwrap();
    }
}
