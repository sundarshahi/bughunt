//! Layer 3: run the fuzz targets a repo already has, in whatever languages it has them.

pub mod langs;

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
    /// Only these languages: rust, go, python, javascript, ruby, java, c, php, custom
    #[arg(long, value_delimiter = ',', value_name = "LANG")]
    pub only: Vec<String>,
}

/// What every language's detector is given.
pub struct Opts<'a> {
    pub repo: &'a Path,
    pub seconds: u64,
    /// This run's folder for logs, corpora and failing inputs.
    pub out: &'a Path,
    /// Paths in the repo that are never searched for targets.
    pub skip: Option<&'a Regex>,
}

/// How a target's result is read.
#[derive(Debug, Clone, PartialEq)]
pub enum Engine {
    /// libFuzzer and everything built on it (cargo-fuzz, Atheris, Jazzer, Jazzer.js, Ruzzy, clang).
    LibFuzzer,
    /// `go test -fuzz`.
    Go,
    /// AFL++: read the `fuzzer_stats` file it leaves in this folder.
    Afl(PathBuf),
    /// PHP-Fuzzer: it never stops by itself and exits 0 either way, so it is stopped at the time
    /// limit and its log is read for crashes.
    Php,
    /// Anything else: a non-zero exit status is a failure.
    Exit,
}

/// One command, run in the repo at low priority.
#[derive(Debug, Clone, Default)]
pub struct Step {
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    /// A folder to put first on PATH for this command.
    pub path_first: Option<PathBuf>,
    /// The folder to run in, when it is not the repo's top folder.
    pub dir: Option<PathBuf>,
    /// Run it directly, not through `nice`: on macOS `nice` drops the preload a sanitizer needs.
    pub direct: bool,
}

impl Step {
    pub fn new(program: &str, args: &[&str]) -> Self {
        Step { program: program.to_string(), args: args.iter().map(|a| a.to_string()).collect(), ..Step::default() }
    }

    fn command(&self, repo: &Path) -> Command {
        let mut c = if self.direct { Command::new(&self.program) } else { tools::niced(&self.program) };
        c.current_dir(self.dir.as_deref().unwrap_or(repo)).args(&self.args).envs(self.env.iter().cloned());
        if let Some(first) = &self.path_first {
            let mut dirs = vec![first.clone()];
            dirs.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()));
            if let Ok(path) = std::env::join_paths(dirs) {
                c.env("PATH", path);
            }
        }
        c
    }

    fn shown(&self) -> String {
        std::iter::once(&self.program).chain(&self.args).cloned().collect::<Vec<_>>().join(" ")
    }
}

pub struct Target {
    pub name: String,
    /// Run first when the target has to be compiled. A target that does not build has failed.
    pub build: Option<Step>,
    pub run: Step,
    pub engine: Engine,
    /// The command that replays one failing input, with `{input}` where its path goes.
    pub repro: Option<String>,
    /// The target's own file in the repo, so a dashboard has somewhere to hang a finding.
    pub source: Option<String>,
}

/// The targets of one language in one repo.
pub struct Group {
    /// rust, go, python, …: what `--only` names.
    pub key: &'static str,
    /// "Python (Atheris)"
    pub title: String,
    /// Why none of these can run here (a missing tool), when that is so.
    pub missing: Option<String>,
    pub targets: Vec<Target>,
}

pub fn run(a: &Args, ctx: &Ctx) -> Result<Report> {
    let repo = a.repo.canonicalize().ok().filter(|p| p.is_dir());
    let repo = repo.ok_or_else(|| format!("{} is not a directory", a.repo.display()))?;
    let cfg = config::load(ctx.config.as_deref(), &repo)?;
    let seconds = a.seconds.or(cfg.fuzz.seconds).unwrap_or(60);
    if seconds == 0 {
        // To libFuzzer, zero means "run forever".
        return Err("seconds must be at least 1".into());
    }
    let name = tools::dir_name(&repo);
    let out = ctx.out_dir.join(&name).join("fuzz");
    fs::create_dir_all(&out).map_err(|e| format!("could not create {}: {e}", out.display()))?;
    let mut report = Report::new("fuzz", name, out.display().to_string());

    for lang in &a.only {
        if !langs::KEYS.contains(&lang.as_str()) {
            return Err(format!("--only {lang}: choose from {}", langs::KEYS.join(", ")));
        }
    }
    let skip = match cfg.fuzz.ignore_paths.split_first() {
        Some((first, rest)) => Some(config::pattern(first, rest, "fuzz.ignore_paths")?),
        None => None,
    };
    let opts = Opts { repo: &repo, seconds, out: &out, skip: skip.as_ref() };
    let groups: Vec<Group> = langs::detect(&opts, &cfg.fuzz)?
        .into_iter()
        .filter(|g| a.only.is_empty() || a.only.iter().any(|o| o == g.key))
        .collect();
    if groups.is_empty() {
        report.open("fuzz", "Fuzz");
        report.say(
            "no fuzz targets found. bughunt looks for the usual layout of each language; see the docs for writing one",
        );
        return Ok(report);
    }
    for group in groups {
        let title = format!("Fuzz: {}", group.title);
        if let Some(why) = group.missing {
            report.could_not_run("fuzz", &title, format!("{why} ({} targets waiting)", group.targets.len()));
            continue;
        }
        report.open("fuzz", &title);
        for target in &group.targets {
            run_target(group.key, target, &opts, &mut report)?;
        }
    }
    Ok(report)
}

fn run_target(key: &str, target: &Target, opts: &Opts, report: &mut Report) -> Result<()> {
    let log = opts.out.join(format!("{key}-{}.log", target.name.replace(['/', ' ', ':'], "_")));
    if let Some(build) = &target.build {
        if !tools::run_logged(&mut build.command(opts.repo), &log)? {
            let text = tools::read_lossy(&log);
            let wrong = Regex::new(r"(?i)error|undefined|cannot|not found").unwrap();
            let mut evidence = vec![format!("did not build: {}", build.shown())];
            evidence.extend(text.lines().filter(|l| wrong.is_match(l)).take(5).map(|l| cut(l.trim(), 300)));
            report.say(format!("FAILED  {}  (did not build)", target.name));
            report.findings.push(failed(key, target, None, evidence, None));
            return Ok(());
        }
    }
    if let Engine::Afl(dir) = &target.engine {
        // Numbers left by an earlier run must not be read as this one's.
        let _ = fs::remove_file(dir.join("fuzzer_stats"));
    }
    // Compiling can be part of the run (cargo, go), so the limit is generous. It is there for a
    // fuzzer that hangs, and for PHP-Fuzzer, which has no time limit of its own.
    let limit = if target.engine == Engine::Php { opts.seconds } else { opts.seconds * 2 + 900 };
    let ran = tools::run_for(&mut target.run.command(opts.repo), &log, limit)?;
    let text = tools::read_lossy(&log);
    let mut outcome = match &target.engine {
        Engine::LibFuzzer => libfuzzer_outcome(&text, ran.ok),
        Engine::Go => go_outcome(&text, ran.ok),
        Engine::Afl(dir) => afl_outcome(&tools::read_lossy(&dir.join("fuzzer_stats")), &text),
        Engine::Php => php_outcome(&text),
        Engine::Exit => exit_outcome(&text, ran.ok),
    };
    if ran.timed_out && target.engine != Engine::Php {
        outcome.failed = true;
        outcome.evidence.insert(0, format!("still running after {limit} seconds, so it was stopped"));
    }
    if outcome.failed {
        report.say(format!("FAILED  {}", target.name));
        report.findings.push(failed(key, target, outcome.runs, outcome.evidence, outcome.input));
    } else {
        let tried = outcome.runs.map(|n| format!("  {} inputs", thousands(n))).unwrap_or_default();
        report.say(format!("clean   {}{tried}", target.name));
    }
    Ok(())
}

fn failed(key: &str, target: &Target, runs: Option<u64>, evidence: Vec<String>, input: Option<String>) -> Finding {
    let replay = match (&target.repro, &input) {
        (Some(repro), Some(input)) => format!("Replay it with: {}. ", repro.replace("{input}", input)),
        (Some(repro), None) => format!("Run it again with: {}. ", repro.replace(" {input}", "").replace("{input}", "")),
        _ => String::new(),
    };
    Finding {
        layer: "fuzz",
        severity: Severity::High,
        rule: "fuzz-failure".into(),
        subject: target.name.clone(),
        path: target.source.clone(),
        line: target.source.as_ref().map(|_| 1),
        message: match runs {
            Some(n) => format!("the target failed after {} inputs", thousands(n)),
            None => "the target failed before it tried any input".into(),
        },
        evidence,
        fix: Some(format!(
            "{replay}Fix the cause, then keep the failing input with the target's seeds so every run tests it again."
        )),
        references: Vec::new(),
        fingerprint: tools::fingerprint(&["fuzz-failure", key, &target.name]),
        status: None,
    }
}

fn last_lines(log: &str, n: usize) -> Vec<String> {
    let lines: Vec<&str> = log.lines().filter(|l| !l.trim().is_empty()).collect();
    lines[lines.len().saturating_sub(n)..].iter().map(|l| cut(l.trim(), 300)).collect()
}

#[derive(Debug, Default)]
pub struct Outcome {
    /// How many inputs were tried, when the fuzzer says.
    pub runs: Option<u64>,
    pub failed: bool,
    pub evidence: Vec<String>,
    /// The saved input that broke the target.
    pub input: Option<String>,
}

/// What a libFuzzer log says: how many inputs ran, and whether one of them broke the target.
///
/// A run failed when its log has a failure summary, when it exited with an error (Jazzer and
/// Jazzer.js report a finding that way, with no summary line), or when it has no final count:
/// a target that never ran to the end did not pass.
pub fn libfuzzer_outcome(log: &str, ok: bool) -> Outcome {
    let runs = Regex::new(r"stat::number_of_executed_units:\s*(\d+)").unwrap();
    let runs: Option<u64> = runs.captures(log).and_then(|c| c[1].parse().ok());
    let telling = Regex::new(
        r"panicked at|assertion|ALARM|Test unit written|^error|^SUMMARY: |Uncaught|Exception: |Error: |\(\w*Error\)|ERROR: ",
    )
    .unwrap();
    let failed = !ok || runs.is_none() || log.lines().any(|l| l.starts_with("SUMMARY: "));
    let mut evidence: Vec<String> = Vec::new();
    let mut lines = log.lines().peekable();
    while let Some(line) = lines.next() {
        // Lines starting with `#` are libFuzzer's progress, which can quote anything.
        if !failed || evidence.len() >= 6 || line.starts_with('#') || !telling.is_match(line) {
            continue;
        }
        let line = cut(line.trim(), 300);
        if !evidence.contains(&line) {
            evidence.push(line);
        }
        // Rust puts the reason on the line after "panicked at".
        if lines.peek().is_some_and(|next| !next.is_empty())
            && evidence.last().is_some_and(|l| l.contains("panicked at"))
        {
            evidence.extend(lines.peek().map(|next| cut(next.trim(), 300)));
        }
    }
    if failed && evidence.is_empty() {
        evidence = last_lines(log, 6);
    }
    let written = Regex::new(r"Test unit written to (\S+)").unwrap();
    let input = written.captures_iter(log).last().map(|c| c[1].to_string()).filter(|_| failed);
    Outcome { runs, failed, evidence, input }
}

/// `go test -fuzz`: the exit status decides; the log says how far it got and where the input went.
pub fn go_outcome(log: &str, ok: bool) -> Outcome {
    let execs = Regex::new(r"execs: (\d+)").unwrap();
    let runs: Option<u64> = execs.captures_iter(log).last().and_then(|c| c[1].parse().ok());
    if ok {
        return Outcome { runs: Some(runs.unwrap_or(0)), ..Outcome::default() };
    }
    let telling = Regex::new(r"--- FAIL|panic: |Failing input|\[build failed\]|cannot find").unwrap();
    let mut evidence: Vec<String> = log.lines().filter(|l| telling.is_match(l)).map(|l| cut(l.trim(), 300)).collect();
    evidence.dedup_by(|a, b| a.split(" (").next() == b.split(" (").next());
    evidence.truncate(6);
    let input = Regex::new(r"(testdata/fuzz/\S+)").unwrap().captures(log).map(|c| c[1].to_string());
    Outcome { runs, failed: true, evidence, input }
}

/// AFL++ writes what happened to `fuzzer_stats`. No such file means it never ran.
pub fn afl_outcome(stats: &str, log: &str) -> Outcome {
    let value = |key: &str| -> Option<u64> {
        stats
            .lines()
            .find_map(|l| l.split_once(':').filter(|(k, _)| k.trim() == key).and_then(|(_, v)| v.trim().parse().ok()))
    };
    let Some(runs) = value("execs_done") else {
        return Outcome { failed: true, evidence: last_lines(log, 6), ..Outcome::default() };
    };
    let crashes = value("saved_crashes").or(value("unique_crashes")).unwrap_or(0);
    let hangs = value("saved_hangs").or(value("unique_hangs")).unwrap_or(0);
    let failed = crashes + hangs > 0;
    let evidence =
        if failed { vec![format!("{crashes} crashing and {hangs} hanging inputs saved by AFL++")] } else { vec![] };
    Outcome { runs: Some(runs), failed, evidence, input: None }
}

/// PHP-Fuzzer prints `CRASH in <file>!` and carries on; it counts its runs on its progress lines.
/// No progress line at all means it never ran.
pub fn php_outcome(log: &str) -> Outcome {
    let runs: Option<u64> =
        Regex::new(r"run: (\d+)").unwrap().captures_iter(log).last().and_then(|c| c[1].parse().ok());
    let crash = Regex::new(r"CRASH in (.+?)!").unwrap();
    let input = crash.captures(log).map(|c| c[1].to_string());
    let failed = input.is_some() || runs.is_none();
    let mut evidence = Vec::new();
    if let Some(at) = log.lines().position(|l| crash.is_match(l)) {
        evidence = log.lines().skip(at).filter(|l| !l.trim().is_empty()).take(4).map(|l| cut(l.trim(), 300)).collect();
    } else if failed {
        evidence = last_lines(log, 6);
    }
    Outcome { runs, failed, evidence, input }
}

/// A fuzzer bughunt does not know: its exit status is all there is to go on.
pub fn exit_outcome(log: &str, ok: bool) -> Outcome {
    Outcome { runs: None, failed: !ok, evidence: if ok { vec![] } else { last_lines(log, 6) }, input: None }
}

/// The flags every libFuzzer-based fuzzer takes, so each language behaves the same.
pub fn libfuzzer_flags(seconds: u64, dict: Option<&Path>, artifacts: &Path) -> Vec<String> {
    let mut flags = vec!["-max_len=4096".to_string(), "-timeout=5".into()];
    if let Some(dict) = dict {
        flags.push(format!("-dict={}", dict.display()));
    }
    flags.push(format!("-artifact_prefix={}/", artifacts.display()));
    flags.push(format!("-max_total_time={seconds}"));
    flags.push("-print_final_stats=1".into());
    flags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clean_run_reports_how_many_inputs_it_tried() {
        let log = "#2\tINITED cov: 12\nDone 88179 runs in 61 second(s)\nstat::number_of_executed_units: 88179\nstat::average_exec_per_sec: 1445\n";
        let o = libfuzzer_outcome(log, true);
        assert_eq!((o.runs, o.failed, o.input), (Some(88179), false, None));
        assert!(o.evidence.is_empty());
    }

    #[test]
    fn a_crash_a_hang_and_a_run_that_never_started_all_fail() {
        let crash = "thread '<unnamed>' panicked at fuzz_targets/mask.rs:21:9:\na found value survived\n==1==ERROR: libFuzzer: deadly signal\nSUMMARY: libFuzzer: deadly signal\nartifact_prefix='x/'; Test unit written to x/crash-ab12\nstat::number_of_executed_units: 412\n";
        let o = libfuzzer_outcome(crash, false);
        assert_eq!((o.runs, o.failed), (Some(412), true));
        assert!(o.evidence[0].contains("panicked at fuzz_targets/mask.rs:21:9"));
        assert_eq!(o.evidence[1], "a found value survived");
        let quoted = "#18\tREDUCE cov: 6 MS: 1 ManualDict- DE: \"SUMMARY: \"-\nstat::number_of_executed_units: 18\n";
        assert!(!libfuzzer_outcome(quoted, true).failed, "progress lines quote the word list and prove nothing");
        assert_eq!(o.input.as_deref(), Some("x/crash-ab12"));

        let hang = "ALARM: working on the last Unit for 6 seconds\nSUMMARY: libFuzzer: timeout\nstat::number_of_executed_units: 9\n";
        assert!(libfuzzer_outcome(hang, false).failed);

        let never = "error: could not compile `shop-fuzz` (bin \"mask\")\n";
        let o = libfuzzer_outcome(never, false);
        assert_eq!((o.runs, o.failed), (None, true));
        assert_eq!(o.evidence, ["error: could not compile `shop-fuzz` (bin \"mask\")"]);
    }

    #[test]
    fn a_finding_reported_only_by_exit_status_is_still_a_finding() {
        // Jazzer and Jazzer.js print no SUMMARY line on a finding; they exit 77.
        let java = "== Java Exception: java.lang.IllegalStateException: planted bug reached\n\tat BugFuzzer.fuzzerTestOneInput(BugFuzzer.java:5)\nDEDUP_TOKEN: 3c5f\n== libFuzzer crashing input ==\nartifact_prefix='a/'; Test unit written to a/crash-3bdf\nstat::number_of_executed_units: 73\n";
        assert!(!libfuzzer_outcome(java, true).failed, "the log alone looks like a clean run");
        let o = libfuzzer_outcome(java, false);
        assert_eq!((o.runs, o.failed, o.input.as_deref()), (Some(73), true, Some("a/crash-3bdf")));
        assert_eq!(o.evidence[0], "== Java Exception: java.lang.IllegalStateException: planted bug reached");

        let node = "==30008== Uncaught Exception: Error: planted bug reached\n    at module.exports.fuzz (fuzz_bug.js:4:9)\nartifact_prefix='a/'; Test unit written to a/crash-a150\nstat::number_of_executed_units: 46215\nDone 46215 runs in 0 second(s)\nstat::number_of_executed_units: 46215\n";
        let o = libfuzzer_outcome(node, false);
        assert!(o.failed && o.evidence[0].contains("Uncaught Exception: Error: planted bug reached"));

        let python = " === Uncaught Python exception: ===\nRuntimeError: planted bug reached\nTraceback (most recent call last):\nSUMMARY: libFuzzer: fuzz target exited\nstat::number_of_executed_units: 131900\n";
        let o = libfuzzer_outcome(python, false);
        assert_eq!(o.evidence[..2], ["=== Uncaught Python exception: ===", "RuntimeError: planted bug reached"]);

        let ruby = "fuzz_bug_harness.rb:12:in 'Object#planted': planted bug reached (RuntimeError)\nSUMMARY: libFuzzer: fuzz target exited\nstat::number_of_executed_units: 52\n";
        assert!(libfuzzer_outcome(ruby, false).evidence[0].ends_with("planted bug reached (RuntimeError)"));

        // No recognisable line at all: say what it printed last instead of nothing.
        let o = libfuzzer_outcome("Alarm clock\n", false);
        assert_eq!((o.failed, o.evidence), (true, vec!["Alarm clock".to_string()]));
    }

    #[test]
    fn the_php_fuzzer_is_read_from_its_log_because_it_always_exits_zero() {
        let clean = "NEW    run: 12 (120/s), ft: 3 (30/s), corp: 2 (4b), len: 2/4096, t: 0s, mem: 4mb\nREDUCE run: 90211 (9021/s), ft: 3\n";
        let o = php_outcome(clean);
        assert_eq!((o.runs, o.failed), (Some(90211), false));
        let broke = "NEW    run: 12 (120/s)\nCRASH in /tmp/a/crash-9f2c.txt!\nError: planted bug reached in /repo/fuzz/target_planted.php:6\nNEW    run: 40 (400/s)\n";
        let o = php_outcome(broke);
        assert_eq!((o.runs, o.failed, o.input.as_deref()), (Some(40), true, Some("/tmp/a/crash-9f2c.txt")));
        assert_eq!(o.evidence[1], "Error: planted bug reached in /repo/fuzz/target_planted.php:6");
        let never = php_outcome("PHP Fatal error:  Uncaught Error: Class not found\n");
        assert_eq!((never.runs, never.failed, never.evidence.len()), (None, true, 1));
    }

    #[test]
    fn go_is_read_from_its_exit_status_and_names_the_saved_input() {
        let clean = "fuzz: elapsed: 3s, execs: 2110 (703/sec), new interesting: 4\nfuzz: elapsed: 10s, execs: 81234 (11303/sec)\nPASS\n";
        let o = go_outcome(clean, true);
        assert_eq!((o.runs, o.failed), (Some(81234), false));
        let broke = "fuzz: elapsed: 0s, execs: 73 (1203/sec)\n--- FAIL: FuzzParse (0.06s)\n    Failing input written to testdata/fuzz/FuzzParse/771e938e4458e983\n    To re-run:\n    go test -run=FuzzParse/771e938e4458e983\nFAIL\n";
        let o = go_outcome(broke, false);
        assert!(o.failed);
        assert_eq!(o.input.as_deref(), Some("testdata/fuzz/FuzzParse/771e938e4458e983"));
        assert!(
            go_outcome("pkg/x.go:3:1: cannot find package\nFAIL\tshop [build failed]\n", false).evidence.len() == 2
        );
    }

    #[test]
    fn afl_is_read_from_its_stats_file() {
        let stats = "start_time        : 1\nexecs_done        : 51234\nsaved_crashes     : 0\nsaved_hangs       : 0\n";
        let o = afl_outcome(stats, "");
        assert_eq!((o.runs, o.failed), (Some(51234), false));
        let o = afl_outcome(&stats.replace("saved_crashes     : 0", "saved_crashes     : 2"), "");
        assert!(o.failed && o.evidence[0].starts_with("2 crashing"));
        let o = afl_outcome("", "[-] PROGRAM ABORT : No instrumentation detected\n");
        assert_eq!((o.runs, o.failed), (None, true));
        assert_eq!(o.evidence, ["[-] PROGRAM ABORT : No instrumentation detected"]);
    }

    #[test]
    fn an_unknown_fuzzer_is_judged_by_its_exit_status() {
        assert!(!exit_outcome("all good\n", true).failed);
        let o = exit_outcome("one\n\ntwo\n", false);
        assert_eq!((o.failed, o.evidence), (true, vec!["one".to_string(), "two".to_string()]));
    }

    #[test]
    fn a_failure_says_how_to_replay_it() {
        let t = Target {
            name: "mask".into(),
            build: None,
            run: Step::new("true", &[]),
            engine: Engine::LibFuzzer,
            repro: Some("cargo +nightly fuzz run mask {input}".into()),
            source: Some("fuzz/fuzz_targets/mask.rs".into()),
        };
        let f = failed("rust", &t, Some(412), vec![], Some("fuzz/artifacts/mask/crash-ab12".into()));
        assert!(f
            .fix
            .as_deref()
            .unwrap()
            .starts_with("Replay it with: cargo +nightly fuzz run mask fuzz/artifacts/mask/crash-ab12. Fix"));
        assert_eq!(f.message, "the target failed after 412 inputs");
        assert_eq!((f.path.as_deref(), f.line), (Some("fuzz/fuzz_targets/mask.rs"), Some(1)));
        let f = failed("rust", &t, None, vec![], None);
        assert!(f.fix.as_deref().unwrap().starts_with("Run it again with: cargo +nightly fuzz run mask. Fix"));
        assert_eq!(f.message, "the target failed before it tried any input");
    }
}
