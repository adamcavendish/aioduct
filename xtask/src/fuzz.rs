use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_FUZZ_DIR: &str = "fuzz";

pub(crate) fn run(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let Some(subcommand) = args.next() else {
        print_help();
        return Err("missing fuzz subcommand (`check` or `explore`)".to_owned());
    };

    match subcommand.as_str() {
        "-h" | "--help" | "help" => {
            print_help();
            Ok(())
        }
        "check" => run_check(args),
        "explore" => run_explore(args),
        other => Err(format!(
            "unknown fuzz subcommand `{other}` (expected `check` or `explore`)"
        )),
    }
}

fn print_help() {
    eprintln!(
        "\
Usage:
  cargo xtask fuzz check --target <NAME> [--fuzz-dir <PATH>]
  cargo xtask fuzz explore --target <NAME> --max-total-time <SECS> [--fuzz-dir <PATH>]

Manage standalone nightly cargo-fuzz targets without inline shell glue:
  check      Verify target & committed seeds exist, build target, and replay seeds (`-runs=0`)
  explore    Seed a temporary corpus directory and run bounded fuzz exploration"
    );
}

struct CheckArgs {
    target: String,
    fuzz_dir: PathBuf,
    show_help: bool,
}

struct ExploreArgs {
    target: String,
    fuzz_dir: PathBuf,
    max_total_time: u64,
    show_help: bool,
}

fn parse_check_args(mut args: impl Iterator<Item = String>) -> Result<CheckArgs, String> {
    let mut target = None;
    let mut fuzz_dir = PathBuf::from(DEFAULT_FUZZ_DIR);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                return Ok(CheckArgs {
                    target: String::new(),
                    fuzz_dir,
                    show_help: true,
                });
            }
            "--target" => target = Some(next_non_empty(&mut args, &arg)?),
            "--fuzz-dir" => fuzz_dir = PathBuf::from(next_non_empty(&mut args, &arg)?),
            other => {
                return Err(format!(
                    "unknown argument `{other}` for `fuzz check` (run `--help` for usage)"
                ));
            }
        }
    }

    let Some(target) = target else {
        return Err("missing required `--target <NAME>` argument".to_owned());
    };
    validate_target_name(&target)?;

    Ok(CheckArgs {
        target,
        fuzz_dir,
        show_help: false,
    })
}

fn parse_explore_args(mut args: impl Iterator<Item = String>) -> Result<ExploreArgs, String> {
    let mut target = None;
    let mut fuzz_dir = PathBuf::from(DEFAULT_FUZZ_DIR);
    let mut max_total_time = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                return Ok(ExploreArgs {
                    target: String::new(),
                    fuzz_dir,
                    max_total_time: 0,
                    show_help: true,
                });
            }
            "--target" => target = Some(next_non_empty(&mut args, &arg)?),
            "--fuzz-dir" => fuzz_dir = PathBuf::from(next_non_empty(&mut args, &arg)?),
            "--max-total-time" => {
                let raw = next_non_empty(&mut args, &arg)?;
                let seconds = raw.parse::<u64>().map_err(|_| {
                    format!("invalid `--max-total-time` value `{raw}`: expected a positive integer")
                })?;
                if seconds == 0 {
                    return Err("`--max-total-time` must be greater than zero".to_owned());
                }
                max_total_time = Some(seconds);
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
        show_help: false,
    })
}

fn next_non_empty(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("flag `{flag}` requires a non-empty value"))
}

fn validate_target_name(target: &str) -> Result<(), String> {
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

fn run_check(args: impl Iterator<Item = String>) -> Result<(), String> {
    let cli = parse_check_args(args)?;
    if cli.show_help {
        print_help();
        return Ok(());
    }

    let seeds_dir = verify_target_and_seeds(&cli.fuzz_dir, &cli.target)?;
    verify_listed_by_cargo_fuzz(&cli.fuzz_dir, &cli.target)?;

    run_cargo_fuzz(
        &cli.fuzz_dir,
        &["build", "--fuzz-dir"],
        &[cli.target.as_str()],
    )?;
    let seeds_arg = path_to_str(&seeds_dir)?;
    run_cargo_fuzz(
        &cli.fuzz_dir,
        &["run", "--fuzz-dir"],
        &[cli.target.as_str(), seeds_arg, "--", "-runs=0"],
    )?;

    Ok(())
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

    let corpus_arg = path_to_str(temp_corpus.path())?;
    let max_time_flag = format!("-max_total_time={}", cli.max_total_time);
    run_cargo_fuzz(
        &cli.fuzz_dir,
        &["run", "--fuzz-dir"],
        &[cli.target.as_str(), corpus_arg, "--", &max_time_flag],
    )?;

    Ok(())
}

fn verify_target_and_seeds(fuzz_dir: &Path, target: &str) -> Result<PathBuf, String> {
    let target_src = fuzz_dir.join("fuzz_targets").join(format!("{target}.rs"));
    if !target_src.is_file() {
        return Err(format!(
            "missing fuzz target source `{}`",
            target_src.display()
        ));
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

fn copy_seed_files(seeds_dir: &Path, dst_dir: &Path) -> Result<usize, String> {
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

fn verify_listed_by_cargo_fuzz(fuzz_dir: &Path, target: &str) -> Result<(), String> {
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
    let listed: BTreeSet<&str> = stdout
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if !listed.contains(target) {
        return Err(format!(
            "fuzz target `{target}` is not listed by `cargo +nightly fuzz list` (found: [{}])",
            listed.into_iter().collect::<Vec<_>>().join(", ")
        ));
    }

    Ok(())
}

fn run_cargo_fuzz(fuzz_dir: &Path, prefix: &[&str], suffix: &[&str]) -> Result<(), String> {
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

fn path_to_str(path: &Path) -> Result<&str, String> {
    path.to_str()
        .ok_or_else(|| format!("non-UTF-8 path `{}`", path.display()))
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(label: &str) -> Result<Self, String> {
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

    fn path(&self) -> &Path {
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
    fn validates_explore_max_total_time_and_target_names() {
        let parsed = parse_explore_args(
            ["--target", "parse_forwarded", "--max-total-time", "300"]
                .into_iter()
                .map(str::to_owned),
        )
        .unwrap();
        assert_eq!(parsed.target, "parse_forwarded");
        assert_eq!(parsed.max_total_time, 300);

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
    }

    #[test]
    fn verifies_seeds_and_copies_into_temp_corpus() {
        let guard = TempDirGuard::create("unit-test").unwrap();
        let fuzz_dir = guard.path();
        fs::create_dir_all(fuzz_dir.join("fuzz_targets")).unwrap();
        fs::create_dir_all(fuzz_dir.join("seeds/demo")).unwrap();
        fs::write(fuzz_dir.join("fuzz_targets/demo.rs"), "// target").unwrap();

        assert!(verify_target_and_seeds(fuzz_dir, "demo").is_err());

        fs::write(fuzz_dir.join("seeds/demo/01.txt"), "seed-data").unwrap();
        let seeds_dir = verify_target_and_seeds(fuzz_dir, "demo").unwrap();

        let corpus = TempDirGuard::create("unit-corpus").unwrap();
        assert_eq!(copy_seed_files(&seeds_dir, corpus.path()).unwrap(), 1);
        assert_eq!(
            fs::read_to_string(corpus.path().join("01.txt")).unwrap(),
            "seed-data"
        );
    }
}
