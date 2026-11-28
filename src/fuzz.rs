//! Layer 3: run the fuzz targets a repo already has. Rust (cargo-fuzz) and Go (native) today.

use crate::finding::{Finding, Report, Severity};
use crate::tools::{self, cut, thousands};
use crate::{config, Ctx, Result};
use regex::Regex;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(clap::Args)]
pub struct Args {
    /// The repo whose fuzz targets to run
    pub repo: PathBuf,
    /// Seconds per target (default 60, or `fuzz.seconds` in bughunt.toml)
    #[arg(long)]
    pub seconds: Option<u64>,
}

pub fn run(a: &Args, ctx: &Ctx) -> Result<Report> {
    let repo = a.repo.canonicalize().ok().filter(|p| p.is_dir());
    let repo = repo.ok_or_else(|| format!("{} is not a directory", a.repo.display()))?;
    let cfg = config::load(ctx.config.as_deref(), &repo)?;
    let seconds = a.seconds.or(cfg.fuzz.seconds).unwrap_or(60);
    let name = tools::dir_name(&repo);
    let out = ctx.out_dir.join(&name).join("fuzz");
    fs::create_dir_all(&out).map_err(|e| format!("could not create {}: {e}", out.display()))?;
    let mut report = Report::new("fuzz", name, out.display().to_string());
    if repo.join("fuzz/Cargo.toml").is_file() {
        rust(&repo, seconds, &out, &mut report)?;
    } else if repo.join("go.mod").is_file() {
        go(&repo, seconds, &out, &mut report)?;
    } else {
        report.summary.push(
            "no fuzz targets found: bughunt runs Rust (fuzz/Cargo.toml) and Go (Fuzz* tests) today; see the README \
             for writing one"
                .into(),
        );
    }
    Ok(report)
}

fn failed(target: &str, runs: Option<u64>, evidence: Vec<String>) -> Finding {
    Finding {
        layer: "fuzz",
        severity: Severity::High,
        rule: "fuzz-failure".into(),
        subject: target.to_string(),
        path: None,
        line: None,
        message: match runs {
            Some(n) => format!("the target failed after {} inputs", thousands(n)),
            None => "the target failed".into(),
        },
        evidence,
        fingerprint: tools::fingerprint(&["fuzz-failure", target]),
    }
}

fn cargo(repo: &Path) -> Command {
    let mut c = tools::niced("cargo");
    c.current_dir(repo).env("RUSTUP_TOOLCHAIN", "nightly");
    // Homebrew keeps rustup's cargo off PATH, and its own cargo cannot pick the nightly toolchain.
    let rustup = Path::new("/opt/homebrew/opt/rustup/bin");
    if rustup.is_dir() {
        let mut dirs = vec![rustup.to_path_buf()];
        dirs.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()));
        if let Ok(path) = std::env::join_paths(dirs) {
            c.env("PATH", path);
        }
    }
    c
}

fn rust(repo: &Path, seconds: u64, out: &Path, report: &mut Report) -> Result<()> {
    tools::need("cargo-fuzz")?;
    let list = tools::capture(cargo(repo).args(["fuzz", "list"]));
    let list = list.ok_or("cargo fuzz list failed: is the nightly toolchain installed? (bughunt doctor)")?;
    let mut dicts: Vec<PathBuf> = fs::read_dir(repo.join("fuzz"))
        .map(|d| d.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "dict")).collect())
        .unwrap_or_default();
    dicts.sort();
    for target in list.split_whitespace() {
        let corpus = format!("fuzz/corpus/{target}");
        fs::create_dir_all(repo.join(&corpus)).map_err(|e| format!("could not create {corpus}: {e}"))?;
        let mut cmd = cargo(repo);
        cmd.args(["fuzz", "run", target, &corpus]);
        let seeds = format!("fuzz/seeds/{target}");
        if repo.join(&seeds).is_dir() {
            cmd.arg(&seeds);
        }
        cmd.args(["--", "-max_len=4096", "-timeout=5"]);
        if let Some(dict) = dicts.first() {
            cmd.arg(format!("-dict={}", dict.display()));
        }
        cmd.args([format!("-max_total_time={seconds}"), "-print_final_stats=1".into()]);
        let log = out.join(format!("{target}.log"));
        tools::run_logged(&mut cmd, &log)?;
        let outcome = libfuzzer_outcome(&tools::read_lossy(&log));
        match (outcome.failed, outcome.runs) {
            (false, Some(n)) => report.summary.push(format!("clean   {target}  {} inputs", thousands(n))),
            (_, runs) => {
                report.summary.push(format!("FAILED  {target}"));
                report.findings.push(failed(target, runs, outcome.evidence));
            }
        }
    }
    Ok(())
}

pub struct Outcome {
    pub runs: Option<u64>,
    pub failed: bool,
    pub evidence: Vec<String>,
}

/// What a libFuzzer log says: how many inputs ran, and whether one of them broke the target.
/// A log with no final count means the target never ran to the end, which is a failure too.
pub fn libfuzzer_outcome(log: &str) -> Outcome {
    let runs = Regex::new(r"stat::number_of_executed_units:\s*(\d+)").unwrap();
    let runs: Option<u64> = runs.captures(log).and_then(|c| c[1].parse().ok());
    let telling = Regex::new(r"panicked at|assertion|ALARM|Test unit written|^error|^SUMMARY: ").unwrap();
    let failed = runs.is_none() || log.lines().any(|l| l.starts_with("SUMMARY: "));
    let evidence = if failed {
        log.lines().filter(|l| telling.is_match(l)).take(6).map(|l| cut(l, 300)).collect()
    } else {
        vec![]
    };
    Outcome { runs, failed, evidence }
}

fn go(repo: &Path, seconds: u64, out: &Path, report: &mut Report) -> Result<()> {
    tools::need("go")?;
    let packages = tools::capture(Command::new("go").current_dir(repo).args(["list", "./..."]));
    let packages = packages.ok_or("go list ./... failed in this module")?;
    let execs = Regex::new(r"execs: (\d+)").unwrap();
    let telling = Regex::new(r"--- FAIL|panic|Failing input|testdata/fuzz").unwrap();
    let mut found = false;
    for pkg in packages.split_whitespace() {
        let listed = tools::capture(Command::new("go").current_dir(repo).args(["test", pkg, "-list", "^Fuzz"]));
        for func in listed.unwrap_or_default().lines().filter(|l| l.starts_with("Fuzz")) {
            found = true;
            let target = format!("{pkg} {func}");
            let log = out.join(format!("{}.log", target.replace(['/', ' '], "_")));
            let mut cmd = tools::niced("go");
            cmd.current_dir(repo).args(["test", pkg, "-run", "^$", "-fuzz", &format!("^{func}$")]);
            cmd.args(["-fuzztime", &format!("{seconds}s")]);
            let ok = tools::run_logged(&mut cmd, &log)?;
            let text = tools::read_lossy(&log);
            let runs: Option<u64> = execs.captures_iter(&text).last().and_then(|c| c[1].parse().ok());
            if ok {
                report.summary.push(format!("clean   {target}  {} inputs", thousands(runs.unwrap_or(0))));
            } else {
                report.summary.push(format!("FAILED  {target}"));
                let evidence =
                    text.lines().filter(|l| telling.is_match(l)).take(6).map(|l| cut(l.trim(), 300)).collect();
                report.findings.push(failed(&target, runs, evidence));
            }
        }
    }
    if !found {
        report.summary.push("no Fuzz* functions in this module yet (see the README: writing a target)".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clean_run_reports_how_many_inputs_it_tried() {
        let log = "#2\tINITED cov: 12\nDone 88179 runs in 61 second(s)\nstat::number_of_executed_units: 88179\nstat::average_exec_per_sec: 1445\n";
        let o = libfuzzer_outcome(log);
        assert_eq!((o.runs, o.failed), (Some(88179), false));
        assert!(o.evidence.is_empty());
    }

    #[test]
    fn a_crash_a_hang_and_a_run_that_never_started_all_fail() {
        let crash = "thread '<unnamed>' panicked at fuzz_targets/mask.rs:21:9:\na found value survived\n==1==ERROR: libFuzzer: deadly signal\nSUMMARY: libFuzzer: deadly signal\nartifact_prefix='x/'; Test unit written to x/crash-ab12\nstat::number_of_executed_units: 412\n";
        let o = libfuzzer_outcome(crash);
        assert_eq!((o.runs, o.failed), (Some(412), true));
        assert!(o.evidence[0].contains("panicked at fuzz_targets/mask.rs:21:9"));
        assert!(o.evidence.iter().any(|l| l.contains("Test unit written to x/crash-ab12")));

        let hang = "ALARM: working on the last Unit for 6 seconds\nSUMMARY: libFuzzer: timeout\nstat::number_of_executed_units: 9\n";
        assert!(libfuzzer_outcome(hang).failed);

        let never = "error: could not compile `shop-fuzz` (bin \"mask\")\n";
        let o = libfuzzer_outcome(never);
        assert_eq!((o.runs, o.failed), (None, true));
        assert_eq!(o.evidence, ["error: could not compile `shop-fuzz` (bin \"mask\")"]);
    }
}
