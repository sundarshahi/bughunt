//! Layer 2: read the code with Opengrep, then cut the result down to what is worth a person's time.

use crate::config::{self, pattern};
use crate::finding::{Finding, Report, Severity};
use crate::{tools, Ctx, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Style, translation and pinning rules: real, but not what a bug hunt is for. `--all` shows them.
const NOISE: &str = "i18n|internationalized|props-spreading|package-dependencies|no-replaceall|stringify-keys\
|html-in-template-string|lazy-load|props-in-state|missing-integrity|plaintext-http-link|javascript-(confirm|alert|prompt)\
|missing-image-version|not-pinned|missing-user|detect-non-literal-fs-filename|path-join-resolve-traversal\
|detect-non-literal-regexp|useless|unquoted|prefer-|missing-noopener|react-href-var|detect-non-literal-require\
|code-string-concat|set-state-on-current-state|remove-package-cache|use-absolute-workdir|detailed-exceptions";
/// Build scripts, fixtures and generated output are not shipped code.
const NOT_SHIPPED: &str = r"(^|/)(scripts|tools|fixtures|public|docs|site|db/seeds|lib/tasks|testdata)/|\.min\.";
/// Folders in the rules repo that are not rules.
const NOT_RULES: [&str; 4] = ["scripts", "stats", "trusted_python", "libsonnet"];
const EXCLUDES: [&str; 10] =
    ["spec", "test", "tests", "__tests__", "e2e", "*.test.*", "*.spec.*", "node_modules", "vendor", "target"];
const RULES_REPO: &str = "https://github.com/opengrep/opengrep-rules.git";

#[derive(clap::Args)]
pub struct Args {
    /// The repo (or any folder) to read
    pub repo: PathBuf,
    /// Scan a clean export of this branch or commit instead of the working files
    #[arg(long = "ref", value_name = "REF")]
    pub git_ref: Option<String>,
    /// Scanner processes to run at once
    #[arg(long, default_value_t = 3)]
    pub jobs: u32,
    /// Show everything, including style rules and files that are not shipped
    #[arg(long)]
    pub all: bool,
    /// Findings already reviewed: only new ones are reported
    #[arg(long, value_name = "FILE")]
    pub baseline: Option<PathBuf>,
    /// Write every current finding to the baseline file and report none
    #[arg(long)]
    pub update_baseline: bool,
}

#[derive(Deserialize)]
pub struct Raw {
    #[serde(default)]
    results: Vec<RawResult>,
    #[serde(default)]
    errors: Vec<serde_json::Value>,
    #[serde(default)]
    paths: RawPaths,
}

#[derive(Deserialize, Default)]
struct RawPaths {
    #[serde(default)]
    scanned: Vec<String>,
}

#[derive(Deserialize)]
struct RawResult {
    check_id: String,
    path: String,
    start: Pos,
    #[serde(default)]
    extra: Extra,
}

#[derive(Deserialize)]
struct Pos {
    line: u64,
}

#[derive(Deserialize, Default)]
struct Extra {
    #[serde(default)]
    message: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    lines: String,
}

pub struct Filters {
    noise: Regex,
    not_shipped: Regex,
}

impl Filters {
    pub fn new(cfg: &config::Scan) -> Result<Self> {
        Ok(Filters {
            noise: pattern(NOISE, &cfg.ignore_rules, "scan.ignore_rules")?,
            not_shipped: pattern(NOT_SHIPPED, &cfg.ignore_paths, "scan.ignore_paths")?,
        })
    }
}

#[derive(Default)]
pub struct Triage {
    pub findings: Vec<Finding>,
    pub raw: usize,
    pub noise: usize,
    pub not_shipped: usize,
}

#[derive(Serialize, Deserialize)]
struct Baseline {
    version: u32,
    fingerprints: BTreeSet<String>,
}

pub fn run(a: &Args, ctx: &Ctx) -> Result<Report> {
    let repo = a.repo.canonicalize().ok().filter(|p| p.is_dir());
    let repo = repo.ok_or_else(|| format!("{} is not a directory", a.repo.display()))?;
    let cfg = config::load(ctx.config.as_deref(), &repo)?;
    let filters = Filters::new(&cfg.scan)?;
    let baseline_path = match (&a.baseline, &cfg.scan.baseline) {
        (Some(given), _) => Some(given.clone()),
        (None, Some(named)) => Some(not_a_way_out(&repo, repo.join(inside_repo(named)?))?),
        (None, None) => None,
    };
    if a.update_baseline && baseline_path.is_none() {
        return Err("say where the baseline goes: --baseline FILE".into());
    }
    tools::need("opengrep")?;
    let rules = tools::rules_dir();
    if !rules.is_dir() {
        fetch_rules(&rules)?;
    }
    let rules = rules.canonicalize().map_err(|e| format!("{}: {e}", rules.display()))?;
    let name = tools::dir_name(&repo);
    let out = ctx.out_dir.join(&name);
    fs::create_dir_all(&out).map_err(|e| format!("could not create {}: {e}", out.display()))?;
    let src = match &a.git_ref {
        Some(r) => export(&repo, r, &out.join("src"))?,
        None => repo.clone(),
    };

    let json = out.join("scan.json");
    let log = out.join("scan.log");
    let _ = fs::remove_file(&json);
    let mut cmd = tools::niced("opengrep");
    cmd.arg("scan");
    for dir in rule_dirs(&rules)? {
        cmd.arg("-f").arg(dir);
    }
    cmd.args(["--taint-intrafile", "--jobs", &a.jobs.to_string(), "--severity", "ERROR", "--severity", "WARNING"]);
    for e in EXCLUDES {
        cmd.args(["--exclude", e]);
    }
    cmd.args(["--exclude-minified-files", "--json", "-o"]).arg(&json).arg("--quiet").arg(&src);
    tools::run_logged(&mut cmd, &log)?;
    let text = fs::read_to_string(&json).map_err(|_| format!("the scan produced nothing; see {}", log.display()))?;
    let raw: Raw = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", json.display()))?;

    let (files, unread) = (raw.paths.scanned.len(), raw.errors.len());
    let mut t = triage(raw, &src, &rules, &filters, a.all);
    let mut report = Report::new("scan", name, out.display().to_string());
    report.suppressed.noise = t.noise;
    report.suppressed.not_shipped = t.not_shipped;

    if let Some(path) = &baseline_path {
        if a.update_baseline {
            let all = Baseline { version: 1, fingerprints: t.findings.iter().map(|f| f.fingerprint.clone()).collect() };
            let body = serde_json::to_string_pretty(&all).map_err(|e| e.to_string())?;
            fs::write(path, body + "\n").map_err(|e| format!("could not write {}: {e}", path.display()))?;
            report.summary.push(format!("{} findings written to {} as reviewed", t.findings.len(), path.display()));
            return Ok(report);
        }
        let known = read_baseline(path)?;
        let before = t.findings.len();
        t.findings.retain(|f| !known.contains(&f.fingerprint));
        report.suppressed.baseline = before - t.findings.len();
    }

    let high = t.findings.iter().filter(|f| f.severity == Severity::High).count();
    report.summary.push(format!(
        "{} raw flags in {} files; {} worth reading ({high} from high-confidence rules)",
        t.raw,
        files,
        t.findings.len()
    ));
    if !a.all {
        let s = &report.suppressed;
        report.summary.push(format!(
            "left out: {} style or housekeeping, {} in files that are not shipped, {} already reviewed",
            s.noise, s.not_shipped, s.baseline
        ));
    }
    if unread > 0 {
        report.summary.push(format!(
            "{unread} files or rules the scanner could only partly read: listed under \"errors\" in {}",
            json.display()
        ));
    }
    if !t.findings.is_empty() {
        report.summary.push("A flag is a candidate, not a bug: read the code behind each line.".into());
    }
    report.findings = t.findings;
    Ok(report)
}

/// A settings file comes with the repo being scanned, so it must not be able to name a file
/// anywhere else on the machine: `--update-baseline` writes to it.
fn inside_repo(named: &Path) -> Result<&Path> {
    let plain = named.components().all(|c| matches!(c, std::path::Component::Normal(_)));
    if plain && named.components().next().is_some() {
        Ok(named)
    } else {
        Err(format!("scan.baseline: {} must be a plain path inside the repo", named.display()))
    }
}

/// A link in the repo could still lead a plain-looking path somewhere else.
fn not_a_way_out(repo: &Path, path: PathBuf) -> Result<PathBuf> {
    let is_link = path.symlink_metadata().map(|m| m.file_type().is_symlink()).unwrap_or(false);
    let folder_inside = path.parent().and_then(|d| d.canonicalize().ok()).is_some_and(|d| d.starts_with(repo));
    if is_link || !folder_inside {
        return Err(format!("scan.baseline: {} must be a plain file in a folder inside the repo", path.display()));
    }
    Ok(path)
}

fn fetch_rules(rules: &Path) -> Result<()> {
    tools::need("git")?;
    let ok = Command::new("git").args(["clone", "--depth", "1", "-q", RULES_REPO]).arg(rules).status();
    match ok {
        Ok(s) if s.success() => Ok(()),
        _ => Err(format!("could not fetch the rules into {}", rules.display())),
    }
}

fn rule_dirs(rules: &Path) -> Result<Vec<PathBuf>> {
    let entries = fs::read_dir(rules).map_err(|e| format!("{}: {e}", rules.display()))?;
    let mut dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .filter(|p| {
            let name = tools::dir_name(p);
            !name.starts_with('.') && !NOT_RULES.contains(&name.as_str())
        })
        .collect();
    dirs.sort();
    if dirs.is_empty() {
        return Err(format!("no rules in {}", rules.display()));
    }
    Ok(dirs)
}

/// A clean copy of one branch: no node_modules, no untracked files, and the checkout is left alone.
fn export(repo: &Path, git_ref: &str, dest: &Path) -> Result<PathBuf> {
    if git_ref.starts_with('-') {
        return Err(format!("{git_ref:?} is not a branch or commit"));
    }
    let failed = || format!("could not export {git_ref} from {}", repo.display());
    let _ = fs::remove_dir_all(dest);
    fs::create_dir_all(dest).map_err(|e| format!("could not create {}: {e}", dest.display()))?;
    let mut git = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["archive", "--format=tar", git_ref])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| failed())?;
    let tar = Command::new("tar").arg("-x").arg("-C").arg(dest).stdin(git.stdout.take().ok_or_else(failed)?).status();
    let git_ok = git.wait().map(|s| s.success()).unwrap_or(false);
    if !git_ok || !tar.map(|s| s.success()).unwrap_or(false) {
        return Err(failed());
    }
    dest.canonicalize().map_err(|_| failed())
}

fn read_baseline(path: &Path) -> Result<BTreeSet<String>> {
    let text = fs::read_to_string(path).map_err(|e| format!("could not read baseline {}: {e}", path.display()))?;
    let b: Baseline = serde_json::from_str(&text).map_err(|e| format!("baseline {}: {e}", path.display()))?;
    Ok(b.fingerprints)
}

/// The scanner names a rule by the full path of its file. Keep what follows the rules folder.
fn rule_id(check_id: &str, rules: &Path) -> String {
    let prefix = rules.to_string_lossy().trim_matches('/').replace('/', ".") + ".";
    if let Some(rest) = check_id.strip_prefix(&prefix) {
        return rest.to_string();
    }
    match check_id.split_once("opengrep-rules.") {
        Some((_, rest)) => rest.to_string(),
        None => check_id.to_string(),
    }
}

fn code_line(r: &RawResult) -> String {
    let given = r.extra.lines.trim();
    let line = if given.is_empty() || given == "requires login" {
        let n = r.start.line.saturating_sub(1) as usize;
        fs::read_to_string(&r.path).ok().and_then(|t| t.lines().nth(n).map(str::to_string)).unwrap_or_default()
    } else {
        given.to_string()
    };
    line.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn triage(raw: Raw, root: &Path, rules: &Path, f: &Filters, all: bool) -> Triage {
    let mut t = Triage { raw: raw.results.len(), ..Triage::default() };
    let mut seen = HashSet::new();
    for r in &raw.results {
        let rule = rule_id(&r.check_id, rules);
        let path = Path::new(&r.path);
        let rel = path.strip_prefix(root).unwrap_or(path).to_string_lossy().into_owned();
        if !seen.insert((rule.clone(), rel.clone(), r.start.line)) {
            continue;
        }
        if !all && f.noise.is_match(&rule) {
            t.noise += 1;
            continue;
        }
        if !all && f.not_shipped.is_match(&rel) {
            t.not_shipped += 1;
            continue;
        }
        let code = code_line(r);
        t.findings.push(Finding {
            layer: "scan",
            severity: if r.extra.severity == "ERROR" { Severity::High } else { Severity::Medium },
            // ponytail: two identical lines in one file share a fingerprint, so reviewing one
            // reviews both. Count them in the baseline if that ever hides a real one.
            fingerprint: tools::fingerprint(&[&rule, &rel, &code]),
            subject: format!("{rel}:{}", r.start.line),
            path: Some(rel),
            line: Some(r.start.line),
            message: r.extra.message.clone(),
            evidence: vec![code],
            rule,
        });
    }
    t.findings.sort_by(|a, b| (a.severity, &a.rule, &a.path, a.line).cmp(&(b.severity, &b.rule, &b.path, b.line)));
    t
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const RULES: &str = "/cache/opengrep-rules";

    fn flag(rule: &str, path: &str, line: u64, code: &str, severity: &str) -> serde_json::Value {
        json!({
            "check_id": format!("cache.opengrep-rules.{rule}"),
            "path": format!("/work/shop/{path}"),
            "start": {"line": line, "col": 1},
            "extra": {"message": "why it matters", "severity": severity, "lines": code},
        })
    }

    fn run(results: Vec<serde_json::Value>, cfg: &config::Scan, all: bool) -> Triage {
        let raw: Raw = serde_json::from_value(json!({"results": results, "paths": {"scanned": ["a", "b"]}})).unwrap();
        triage(raw, Path::new("/work/shop"), Path::new(RULES), &Filters::new(cfg).unwrap(), all)
    }

    fn sample() -> Vec<serde_json::Value> {
        vec![
            flag("ruby.rails.security.sql-injection", "app/models/order.rb", 12, "  Order.where(x)  ", "ERROR"),
            flag("ruby.rails.security.sql-injection", "app/models/order.rb", 12, "  Order.where(x)  ", "ERROR"),
            flag("javascript.react.i18n.missing-label", "src/App.tsx", 3, "<b>Hi</b>", "WARNING"),
            flag("javascript.lang.security.eval", "scripts/build.js", 9, "eval(x)", "ERROR"),
            flag("javascript.lang.security.eval", "src/run.js", 4, "eval(input)", "WARNING"),
        ]
    }

    #[test]
    fn style_rules_and_unshipped_files_are_left_out_and_counted() {
        let t = run(sample(), &config::Scan::default(), false);
        let got: Vec<_> = t.findings.iter().map(|f| (f.subject.as_str(), f.severity)).collect();
        assert_eq!(got, [("app/models/order.rb:12", Severity::High), ("src/run.js:4", Severity::Medium)]);
        assert_eq!((t.raw, t.noise, t.not_shipped), (5, 1, 1));
        assert_eq!(t.findings[0].rule, "ruby.rails.security.sql-injection");
        assert_eq!(t.findings[0].evidence, ["Order.where(x)"]);
    }

    #[test]
    fn all_shows_everything_once() {
        let t = run(sample(), &config::Scan::default(), true);
        assert_eq!(t.findings.len(), 4);
        assert_eq!((t.noise, t.not_shipped), (0, 0));
    }

    #[test]
    fn a_repo_can_leave_out_its_own_rules_and_paths() {
        let cfg = config::Scan {
            ignore_rules: vec!["sql-injection".into()],
            ignore_paths: vec!["^src/run".into()],
            baseline: None,
        };
        let t = run(sample(), &cfg, false);
        assert!(t.findings.is_empty());
        assert_eq!((t.noise, t.not_shipped), (2, 2));
    }

    #[test]
    fn a_fingerprint_survives_the_line_moving_but_not_the_code_changing() {
        let at = |line, code| {
            let t = run(
                vec![flag("go.lang.security.exec", "cmd/main.go", line, code, "ERROR")],
                &config::Scan::default(),
                false,
            );
            t.findings[0].fingerprint.clone()
        };
        assert_eq!(at(10, "exec.Command(name)"), at(48, "\texec.Command(name)"));
        assert_ne!(at(10, "exec.Command(name)"), at(10, "exec.Command(other)"));
    }

    #[test]
    fn a_repo_cannot_point_its_baseline_outside_itself() {
        for ok in ["known.json", "ci/bughunt-baseline.json"] {
            assert!(inside_repo(Path::new(ok)).is_ok(), "{ok}");
        }
        for escape in ["/etc/hosts", "../known.json", "ci/../../known.json", "~/../x", "", "./known.json"] {
            let escaped =
                escape.contains("..") || escape.starts_with('/') || escape.is_empty() || escape.starts_with("./");
            assert_eq!(inside_repo(Path::new(escape)).is_err(), escaped, "{escape}");
        }
    }

    #[test]
    fn where_the_rules_are_kept_never_decides_what_is_noise() {
        // The scanner's own id starts with the rules folder's path; a folder named like a
        // style rule must not hide every finding.
        let rules = Path::new("/home/prefer-me/useless/opengrep-rules");
        let id = "home.prefer-me.useless.opengrep-rules.python.lang.security.exec";
        assert_eq!(rule_id(id, rules), "python.lang.security.exec");
        assert_eq!(rule_id("elsewhere.opengrep-rules.python.exec", rules), "python.exec");
        assert_eq!(rule_id("custom.rule", rules), "custom.rule");
    }
}
