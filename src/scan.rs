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

/// Style and housekeeping rules: translation strings, formatting, tidiness. Real, but not what a
/// bug hunt is for. `--all` shows them.
const STYLE: &str =
    "i18n|internationalized|props-spreading|package-dependencies|no-replaceall|stringify-keys|lazy-load\
|props-in-state|javascript-(confirm|alert|prompt)|missing-image-version|useless|prefer-|set-state-on-current-state\
|remove-package-cache|use-absolute-workdir";
/// Security rules that flag every use of a common construct (any file path built from a variable,
/// any link opened in a new tab). On a real codebase they bury the shortlist, so they are counted
/// on their own line and shown with `--broad` or `--all`. They are not style, and are not called it.
const BROAD: &str = "html-in-template-string|missing-integrity|plaintext-http-link|not-pinned|missing-user\
|detect-non-literal-fs-filename|path-join-resolve-traversal|detect-non-literal-regexp|unquoted|missing-noopener\
|react-href-var|detect-non-literal-require|code-string-concat|detailed-exceptions";
/// Build scripts, fixtures and generated output are not shipped code.
const NOT_SHIPPED: &str = r"(^|/)(scripts|tools|fixtures|public|docs|site|db/seeds|lib/tasks|testdata)/|\.min\.";
/// Folders in the rules repo that are not rules.
const NOT_RULES: [&str; 4] = ["scripts", "stats", "trusted_python", "libsonnet"];
const EXCLUDES: [&str; 10] =
    ["spec", "test", "tests", "__tests__", "e2e", "*.test.*", "*.spec.*", "node_modules", "vendor", "target"];
const RULES_REPO: &str = "https://github.com/opengrep/opengrep-rules.git";
/// The rules this version was tested with. Everyone on one bughunt version reads the same rules.
const RULES_COMMIT: &str = "f1d2b562b414783763fd02a6ed2736eaed622efa";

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
    /// Also show the broad security rules that flag every use of a common construct
    #[arg(long)]
    pub broad: bool,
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
    /// The rule's own suggested replacement, when it has one.
    #[serde(default)]
    fix: Option<String>,
    #[serde(default)]
    metadata: serde_json::Value,
}

pub struct Filters {
    noise: Regex,
    broad: Regex,
    not_shipped: Regex,
}

/// What to show beyond the shortlist.
#[derive(Clone, Copy, PartialEq)]
pub enum Show {
    Shortlist,
    Broad,
    All,
}

impl Filters {
    pub fn new(cfg: &config::Scan) -> Result<Self> {
        Ok(Filters {
            noise: pattern(STYLE, &cfg.ignore_rules, "scan.ignore_rules")?,
            broad: Regex::new(BROAD).map_err(|e| e.to_string())?,
            not_shipped: pattern(NOT_SHIPPED, &cfg.ignore_paths, "scan.ignore_paths")?,
        })
    }
}

#[derive(Default)]
pub struct Triage {
    pub findings: Vec<Finding>,
    pub raw: usize,
    pub noise: usize,
    pub broad: usize,
    pub not_shipped: usize,
    /// Rated low: unlikely to be exploitable, or little harm if it were.
    pub low: usize,
}

/// How serious a flag is, from what the rule itself says about it: how likely it is to be
/// exploitable and how much harm it would do (the OWASP risk matrix), and high only when its author
/// is confident it is rarely wrong. None: not a security rule.
///
/// A rule's own "error" or "warning" says little: an md5 used for a cache key and SQL built from a
/// request are both errors to some rule. A taint trace says little too: every taint rule's flag has
/// one, and the rule's likelihood already counts it.
pub fn rate(rule: &str, severity: &str, metadata: &serde_json::Value) -> Option<Severity> {
    let level = |key: &str| {
        let v = &metadata[key];
        let word = v.as_str().or_else(|| v.get(0).and_then(|x| x.as_str())).unwrap_or("");
        match word.to_ascii_uppercase().as_str() {
            "HIGH" => Some(3),
            "MEDIUM" => Some(2),
            "LOW" => Some(1),
            _ => None,
        }
    };
    match (level("likelihood"), level("impact")) {
        (Some(l), Some(i)) => Some(match (i, l) {
            (3, 2..) | (2, 3) if level("confidence") == Some(3) => Severity::High,
            (3, _) | (2, 2..) | (1, 3) => Severity::Medium,
            _ => Severity::Low,
        }),
        // An older rule that does not say: only security rules count, and only errors are medium.
        _ if rule.contains(".security.") => Some(if severity == "ERROR" { Severity::Medium } else { Severity::Low }),
        _ => None,
    }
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
    let out = out.canonicalize().map_err(|e| format!("{}: {e}", out.display()))?;
    let src = match &a.git_ref {
        Some(r) => export(&repo, r, &out.join("src"))?,
        None => repo.clone(),
    };

    let json = out.join("scan.json");
    let log = out.join("scan.log");
    let _ = fs::remove_file(&json);
    let mut cmd = tools::niced("opengrep");
    // Run from the rules folder with each rule set named by its folder, so a rule is called
    // `python.lang.security…` wherever the rules are kept and wherever bughunt is run from.
    cmd.current_dir(&rules).arg("scan");
    for dir in rule_dirs(&rules)? {
        cmd.arg("-f").arg(tools::dir_name(&dir));
    }
    cmd.args(["--taint-intrafile", "--jobs", &a.jobs.to_string(), "--severity", "ERROR", "--severity", "WARNING"]);
    // The repo being scanned does not get to switch findings off: not with a comment on the
    // line, and not with an ignore file of its own.
    cmd.args(["--disable-nosem", "--semgrepignore-filename=.bughunt-uses-no-ignore-file"]);
    for e in EXCLUDES {
        cmd.args(["--exclude", e]);
    }
    cmd.args(["--exclude-minified-files", "--json", "-o"]).arg(&json).arg("--quiet").arg(&src);
    let ok = tools::run_logged(&mut cmd, &log)?;
    let text = fs::read_to_string(&json).map_err(|_| format!("the scan produced nothing; see {}", log.display()))?;
    let raw: Raw = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", json.display()))?;
    // A scan that broke is not a scan that found nothing.
    let broke = raw.errors.iter().find(|e| e["level"] == "error");
    if let Some(e) = broke {
        let said = e["message"].as_str().or(e["type"].as_str()).unwrap_or("no reason given");
        return Err(format!("the scanner failed: {}; see {}", tools::cut(said.trim(), 300), json.display()));
    }
    if !ok {
        return Err(format!("the scanner stopped with an error; see {}", log.display()));
    }
    if raw.paths.scanned.is_empty() {
        return Err(format!("the scanner read no files in {}", src.display()));
    }

    let (files, unread) = (raw.paths.scanned.len(), raw.errors.len());
    let show = match (a.all, a.broad) {
        (true, _) => Show::All,
        (false, true) => Show::Broad,
        (false, false) => Show::Shortlist,
    };
    let mut t = triage(raw, &src, &rules, &filters, show);
    let mut report = Report::new("scan", name, out.display().to_string());
    report.open("scan", "Read the code");
    report.suppressed.noise = t.noise;
    report.suppressed.broad = t.broad;
    report.suppressed.not_shipped = t.not_shipped;
    report.suppressed.low = t.low;

    if let Some(path) = &baseline_path {
        if a.update_baseline {
            let all = Baseline { version: 1, fingerprints: t.findings.iter().map(|f| f.fingerprint.clone()).collect() };
            let body = serde_json::to_string_pretty(&all).map_err(|e| e.to_string())?;
            fs::write(path, body + "\n").map_err(|e| format!("could not write {}: {e}", path.display()))?;
            report.say(format!("{} findings written to {} as reviewed", t.findings.len(), path.display()));
            return Ok(report);
        }
        let known = read_baseline(path)?;
        let before = t.findings.len();
        t.findings.retain(|f| !known.contains(&f.fingerprint));
        report.suppressed.baseline = before - t.findings.len();
    }

    let high = t.findings.iter().filter(|f| f.severity == Severity::High).count();
    report.say(format!(
        "{} raw flags in {} files; {} worth reading ({high} rated high: likely to be exploitable, and harmful)",
        t.raw,
        files,
        t.findings.len()
    ));
    if !a.all {
        let s = &report.suppressed;
        report.say(format!(
            "left out: {} rated low (unlikely to be exploitable, or little harm; --broad shows them), {} from broad rules \
             (--broad), {} not security (style, correctness), {} in files that are not shipped, {} already reviewed",
            s.low, s.broad, s.noise, s.not_shipped, s.baseline
        ));
    }
    if unread > 0 {
        report.say(format!(
            "{unread} files or rules the scanner could only partly read: listed under \"errors\" in {}",
            json.display()
        ));
    }
    if !t.findings.is_empty() {
        report.say("A flag is a candidate, not a bug: read the code behind each line.");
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

/// The rules at the commit this version was tested with, and nothing newer.
fn fetch_rules(rules: &Path) -> Result<()> {
    tools::need("git")?;
    let git = |args: &[&str]| {
        let quiet = |c: &mut Command| c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
        quiet(Command::new("git").arg("-C").arg(rules).args(args)).is_ok_and(|s| s.success())
    };
    fs::create_dir_all(rules).map_err(|e| format!("could not create {}: {e}", rules.display()))?;
    if git(&["init", "-q"])
        && git(&["fetch", "-q", "--depth", "1", RULES_REPO, RULES_COMMIT])
        && git(&["checkout", "-q", "FETCH_HEAD"])
    {
        return Ok(());
    }
    let _ = fs::remove_dir_all(rules);
    Err(format!("could not fetch the rules into {}", rules.display()))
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
///
/// Through a throwaway index, not `git archive`: an archive leaves out whatever the branch's own
/// `.gitattributes` marks `export-ignore`, which would let a repo keep files from being read.
fn export(repo: &Path, git_ref: &str, dest: &Path) -> Result<PathBuf> {
    if git_ref.starts_with('-') {
        return Err(format!("{git_ref:?} is not a branch or commit"));
    }
    let failed = || format!("could not export {git_ref} from {}", repo.display());
    let _ = fs::remove_dir_all(dest);
    fs::create_dir_all(dest).map_err(|e| format!("could not create {}: {e}", dest.display()))?;
    let dest = dest.canonicalize().map_err(|_| failed())?;
    let index = dest.with_extension("index");
    let _ = fs::remove_file(&index);
    let git = |args: &[&str]| {
        let run = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(args)
            .env("GIT_INDEX_FILE", &index)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        run.is_ok_and(|s| s.success())
    };
    let prefix = format!("--prefix={}/", dest.display());
    let done = git(&["read-tree", git_ref]) && git(&["checkout-index", "-a", &prefix]);
    let _ = fs::remove_file(&index);
    done.then_some(dest).ok_or_else(failed)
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

fn code_line(r: &RawResult, root: &Path) -> String {
    let given = r.extra.lines.trim();
    let line = if given.is_empty() || given == "requires login" {
        // Only ever from a plain file inside the folder that was scanned, whatever the scanner's output names.
        let path = Path::new(&r.path);
        let inside = path.starts_with(root) && path.symlink_metadata().is_ok_and(|m| m.is_file());
        let n = r.start.line.saturating_sub(1) as usize;
        let text = if inside { fs::read_to_string(path).ok() } else { None };
        text.and_then(|t| t.lines().nth(n).map(str::to_string)).unwrap_or_default()
    } else {
        given.to_string()
    };
    line.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Weakness ids and links from the rule: `CWE-89`, an OWASP category, where the rule is explained.
fn references(metadata: &serde_json::Value) -> Vec<String> {
    let list = |key: &str| -> Vec<String> {
        match &metadata[key] {
            serde_json::Value::String(s) => vec![s.clone()],
            serde_json::Value::Array(a) => a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
            _ => Vec::new(),
        }
    };
    let mut out: Vec<String> =
        list("cwe").iter().map(|c| c.split(':').next().unwrap_or(c).trim().to_string()).collect();
    out.extend(list("owasp").into_iter().take(2).map(|o| format!("OWASP {o}")));
    out.extend(list("references").into_iter().filter(|r| r.starts_with("https://")).take(2));
    out.dedup();
    out
}

/// Rules that flag a credential written into the code.
pub(crate) fn about_secrets(rule: &str) -> bool {
    let r = rule.to_ascii_lowercase();
    r.contains("secret")
        || r.contains("api-key")
        || r.contains("password")
        || r.contains("token")
        || r.contains("private-key")
        || r.contains("credential")
}

/// The code line with every quoted value and every long token replaced.
pub(crate) fn mask(code: &str) -> String {
    let quoted = Regex::new(r#"(["'`])[^"'`]{4,}(["'`])"#).unwrap();
    let long = Regex::new(r"[A-Za-z0-9+/=_\-]{20,}").unwrap();
    let once = quoted.replace_all(code, "${1}REDACTED${2}");
    long.replace_all(&once, "REDACTED").into_owned()
}

pub fn triage(raw: Raw, root: &Path, rules: &Path, f: &Filters, show: Show) -> Triage {
    let mut t = Triage { raw: raw.results.len(), ..Triage::default() };
    let mut seen = HashSet::new();
    for r in &raw.results {
        let rule = rule_id(&r.check_id, rules);
        let path = Path::new(&r.path);
        let rel = path.strip_prefix(root).unwrap_or(path).to_string_lossy().into_owned();
        if !seen.insert((rule.clone(), rel.clone(), r.start.line)) {
            continue;
        }
        if show != Show::All && f.noise.is_match(&rule) {
            t.noise += 1;
            continue;
        }
        if show == Show::Shortlist && f.broad.is_match(&rule) {
            t.broad += 1;
            continue;
        }
        if show != Show::All && f.not_shipped.is_match(&rel) {
            t.not_shipped += 1;
            continue;
        }
        let severity = match rate(&rule, &r.extra.severity, &r.extra.metadata) {
            None if show != Show::All => {
                t.noise += 1;
                continue;
            }
            None => Severity::Low,
            Some(Severity::Low) if show == Show::Shortlist => {
                t.low += 1;
                continue;
            }
            Some(s) => s,
        };
        let code = code_line(r, root);
        // A secret found by reading the code is never shown, and never part of an identity.
        let code = if about_secrets(&rule) { mask(&code) } else { code };
        t.findings.push(Finding {
            layer: "scan",
            severity,
            // ponytail: two identical lines in one file share a fingerprint, so reviewing one
            // reviews both. Count them in the baseline if that ever hides a real one.
            fingerprint: tools::fingerprint(&[&rule, &rel, &code]),
            status: None,
            subject: format!("{rel}:{}", r.start.line),
            path: Some(rel),
            line: Some(r.start.line),
            message: r.extra.message.clone(),
            evidence: vec![code],
            fix: r
                .extra
                .fix
                .as_ref()
                .filter(|f| !f.trim().is_empty())
                .map(|f| format!("The rule suggests replacing the flagged code with: {}", f.trim())),
            references: references(&r.extra.metadata),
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

    /// The flag with what its rule says about likelihood and impact.
    fn rated(mut flag: serde_json::Value, likelihood: &str, impact: &str) -> serde_json::Value {
        flag["extra"]["metadata"] = json!({"confidence": "HIGH", "likelihood": likelihood, "impact": impact});
        flag
    }

    fn run(results: Vec<serde_json::Value>, cfg: &config::Scan, all: bool) -> Triage {
        let raw: Raw = serde_json::from_value(json!({"results": results, "paths": {"scanned": ["a", "b"]}})).unwrap();
        triage(
            raw,
            Path::new("/work/shop"),
            Path::new(RULES),
            &Filters::new(cfg).unwrap(),
            if all { Show::All } else { Show::Shortlist },
        )
    }

    fn sample() -> Vec<serde_json::Value> {
        let sql = flag("ruby.rails.security.sql-injection", "app/models/order.rb", 12, "  Order.where(x)  ", "ERROR");
        vec![
            rated(sql.clone(), "MEDIUM", "HIGH"),
            rated(sql, "MEDIUM", "HIGH"),
            flag("javascript.react.i18n.missing-label", "src/App.tsx", 3, "<b>Hi</b>", "WARNING"),
            flag("javascript.lang.security.eval", "scripts/build.js", 9, "eval(x)", "ERROR"),
            rated(flag("javascript.lang.security.eval", "src/run.js", 4, "eval(input)", "WARNING"), "LOW", "HIGH"),
            rated(flag("php.lang.security.weak-crypto", "app/Cache.php", 7, "md5($key)", "WARNING"), "LOW", "MEDIUM"),
            flag("dockerfile.correctness.multiple-entrypoint-instructions", "Dockerfile", 30, "ENTRYPOINT x", "ERROR"),
        ]
    }

    #[test]
    fn style_rules_and_unshipped_files_are_left_out_and_counted() {
        let t = run(sample(), &config::Scan::default(), false);
        let got: Vec<_> = t.findings.iter().map(|f| (f.subject.as_str(), f.severity)).collect();
        assert_eq!(got, [("app/models/order.rb:12", Severity::High), ("src/run.js:4", Severity::Medium)]);
        assert_eq!((t.raw, t.noise, t.not_shipped, t.low), (7, 2, 1, 1));
        assert_eq!(t.findings[0].rule, "ruby.rails.security.sql-injection");
        assert_eq!(t.findings[0].evidence, ["Order.where(x)"]);
    }

    #[test]
    fn all_shows_everything_once() {
        let t = run(sample(), &config::Scan::default(), true);
        assert_eq!(t.findings.len(), 6);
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
        assert_eq!((t.noise, t.not_shipped, t.low), (3, 2, 1));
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
    fn a_finding_carries_its_weakness_ids_and_the_rules_fix() {
        let mut one = flag("python.lang.security.exec", "run.py", 3, "exec(x)", "ERROR");
        one["extra"]["fix"] = json!("ast.literal_eval(x)");
        one["extra"]["metadata"] = json!({
            "cwe": ["CWE-95: Improper Neutralization of Directives in Dynamically Evaluated Code"],
            "owasp": ["A03:2021 - Injection", "A05:2025 - Injection", "ignored"],
            "references": ["https://example.com/exec", "http://example.com/plain", "https://example.com/two", "https://example.com/three"],
        });
        let f =
            run(vec![one, flag("go.lang.security.exec", "main.go", 1, "x", "ERROR")], &config::Scan::default(), false)
                .findings;
        let py = f.iter().find(|x| x.rule.starts_with("python")).unwrap();
        assert_eq!(py.fix.as_deref(), Some("The rule suggests replacing the flagged code with: ast.literal_eval(x)"));
        assert_eq!(
            py.references,
            [
                "CWE-95",
                "OWASP A03:2021 - Injection",
                "OWASP A05:2025 - Injection",
                "https://example.com/exec",
                "https://example.com/two"
            ]
        );
        let go = f.iter().find(|x| x.rule.starts_with("go")).unwrap();
        assert!(go.fix.is_none() && go.references.is_empty());
    }

    #[test]
    fn severity_comes_from_how_likely_how_harmful_and_how_often_the_rule_is_right() {
        let m = |c: &str, l: &str, i: &str| json!({"confidence": c, "likelihood": l, "impact": i});
        let rated = |rule: &str, sev: &str, meta: serde_json::Value| rate(rule, sev, &meta);
        // What made a Laravel app's short list all noise: hashes for cache keys, deleting the app's own
        // temp files, cookie settings; and a Docker rule that is not about security at all.
        assert_eq!(rated("php.lang.security.weak-crypto", "ERROR", m("MEDIUM", "LOW", "MEDIUM")), Some(Severity::Low));
        assert_eq!(rated("php.lang.security.unlink-use", "WARNING", m("LOW", "LOW", "MEDIUM")), Some(Severity::Low));
        let cookie = rated("php.laravel.security.laravel-cookie-secure-set", "ERROR", m("LOW", "LOW", "LOW"));
        assert_eq!(cookie, Some(Severity::Low));
        assert_eq!(rated("dockerfile.correctness.multiple-entrypoint-instructions", "ERROR", json!({})), None);
        // Our two Rails backends: 158 flags of this rule, every one scoped by hand. Harmful if real,
        // but its author is only moderately sure, so it is not called high.
        let unscoped =
            rated("ruby.rails.security.brakeman.check-unscoped-find", "WARNING", m("MEDIUM", "MEDIUM", "HIGH"));
        assert_eq!(unscoped, Some(Severity::Medium));
        // The lab's planted SQL injection and eval: unlikely by rule, but harmful, so kept.
        let sql = rated("python.lang.security.audit.formatted-sql-query", "WARNING", m("LOW", "LOW", "HIGH"));
        assert_eq!(sql, Some(Severity::Medium));
        let shell = rated("yaml.github-actions.security.run-shell-injection", "ERROR", m("HIGH", "HIGH", "HIGH"));
        assert_eq!(shell, Some(Severity::High));
        assert_eq!(rated("x.security.old-rule", "ERROR", json!({})), Some(Severity::Medium));
        assert_eq!(rated("x.security.old-rule", "WARNING", json!({})), Some(Severity::Low));
    }

    #[test]
    fn a_secret_found_by_reading_the_code_is_never_shown() {
        let secret = "Qm7vT2xR9pLk4WzN8cYb3HsJ6dFg1AeU";
        let t = run(
            vec![
                flag(
                    "generic.secrets.security.detected-generic-api-key",
                    "config/settings.py",
                    3,
                    &format!("payments_api_key = \"{secret}\""),
                    "ERROR",
                ),
                flag(
                    "generic.secrets.security.detected-private-key",
                    "deploy/key",
                    1,
                    &format!("key: {secret}xyz"),
                    "ERROR",
                ),
                rated(flag("python.lang.security.eval", "run.py", 1, "eval(\"1+1\")", "WARNING"), "LOW", "HIGH"),
            ],
            &config::Scan::default(),
            false,
        );
        for f in &t.findings {
            assert!(!f.evidence[0].contains(secret), "{:?}", f.evidence);
        }
        let shown: Vec<_> = t.findings.iter().map(|f| f.evidence[0].as_str()).collect();
        assert_eq!(shown, ["payments_api_key = \"REDACTED\"", "key: REDACTED", "eval(\"1+1\")"]);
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
