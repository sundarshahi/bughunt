//! Leaked secrets: keys, passwords and tokens in the files and in the whole git history, by gitleaks.
//! A secret is never shown: gitleaks is told to redact it, and bughunt keeps only where it is.

use crate::finding::{Finding, Report, Severity};
use crate::tools::{self, cut};
use crate::{Ctx, Result};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(clap::Args)]
pub struct Args {
    /// The repo to search
    pub repo: PathBuf,
    /// Only the files as they are now, not the git history
    #[arg(long)]
    pub no_history: bool,
}

#[derive(Deserialize, Clone)]
#[serde(rename_all = "PascalCase")]
pub struct Leak {
    #[serde(rename = "RuleID")]
    rule_id: String,
    #[serde(default)]
    description: String,
    file: String,
    start_line: u64,
    #[serde(default)]
    commit: String,
    #[serde(default)]
    date: String,
    #[serde(default, rename = "Match")]
    matched: String,
}

pub fn run(a: &Args, ctx: &Ctx) -> Result<Report> {
    let repo = a.repo.canonicalize().ok().filter(|p| p.is_dir());
    let repo = repo.ok_or_else(|| format!("{} is not a directory", a.repo.display()))?;
    tools::need("gitleaks")?;
    let name = tools::dir_name(&repo);
    let out = ctx.out_dir.join(&name).join("secrets");
    fs::create_dir_all(&out).map_err(|e| format!("could not create {}: {e}", out.display()))?;
    let mut report = Report::new("secrets", name, out.display().to_string());
    report.open("secrets", "Leaked secrets");

    // The repo does not get to switch rules off: its own .gitleaks.toml, .gitleaksignore and
    // `gitleaks:allow` comments are not used. Ours keeps every built-in rule.
    let config = out.join("gitleaks.toml");
    fs::write(&config, "[extend]\nuseDefault = true\n")
        .map_err(|e| format!("could not write {}: {e}", config.display()))?;
    let no_ignore = out.join("no-ignore");
    fs::create_dir_all(&no_ignore).map_err(|e| e.to_string())?;

    let now = gitleaks(&repo, "dir", &config, &no_ignore, &out)?;
    let history = if a.no_history || !repo.join(".git").exists() {
        if !a.no_history {
            report.say("no git history here: only the files as they are now were searched");
        }
        Vec::new()
    } else {
        gitleaks(&repo, "git", &config, &no_ignore, &out)?
    };
    let t = triage(&now, &history);
    report.say(format!(
        "{} secrets in the files as they are now, {} more only in the git history",
        t.findings.iter().filter(|f| f.rule.ends_with("in-files")).count(),
        t.findings.iter().filter(|f| f.rule.ends_with("in-history")).count()
    ));
    report.say("no secret is shown: each was redacted by gitleaks before bughunt read it");
    report.findings = t.findings;
    Ok(report)
}

fn gitleaks(repo: &Path, mode: &str, config: &Path, no_ignore: &Path, out: &Path) -> Result<Vec<Leak>> {
    let json = out.join(format!("gitleaks-{mode}.json"));
    let log = out.join(format!("gitleaks-{mode}.log"));
    let _ = fs::remove_file(&json);
    let mut cmd = tools::niced("gitleaks");
    // Run from inside the repo, so paths in the result are the repo's own (config/settings.py).
    cmd.current_dir(repo).arg(mode).arg(".").args(["--report-format", "json", "--report-path"]).arg(&json);
    cmd.args(["--redact", "--no-banner", "--log-level", "warn", "--ignore-gitleaks-allow", "--exit-code", "0"]);
    cmd.arg("--config").arg(config).arg("--gitleaks-ignore-path").arg(no_ignore);
    let ok = tools::run_logged(&mut cmd, &log)?;
    let said = tools::read_lossy(&log);
    // gitleaks can log an error, such as "not a git repository", and still exit 0.
    if !ok || said.contains("ERR") || said.contains("fatal:") {
        let why =
            said.lines().find(|l| l.contains("ERR") || l.contains("fatal:")).unwrap_or("it stopped with an error");
        return Err(format!("gitleaks ({mode}) failed: {}; see {}", cut(&strip_colours(why), 200), log.display()));
    }
    let text =
        fs::read_to_string(&json).map_err(|_| format!("gitleaks ({mode}) wrote no result; see {}", log.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", json.display()))
}

fn strip_colours(s: &str) -> String {
    regex::Regex::new(r"\x1b\[[0-9;]*m").unwrap().replace_all(s, "").trim().to_string()
}

pub struct Triage {
    pub findings: Vec<Finding>,
}

/// A rule named after a provider (aws-access-token, github-pat) matches that provider's format
/// exactly; the generic ones guess from a name and how random the value looks.
fn generic(rule: &str) -> bool {
    rule.starts_with("generic") || rule.contains("generic")
}

pub fn triage(now: &[Leak], history: &[Leak]) -> Triage {
    let mut findings = Vec::new();
    let mut in_files: BTreeMap<(String, String), u64> = BTreeMap::new();
    for l in now {
        in_files.insert((l.file.clone(), l.rule_id.clone()), l.start_line);
        let severity = if generic(&l.rule_id) { Severity::High } else { Severity::Critical };
        findings.push(Finding {
            layer: "secrets",
            severity,
            rule: format!("{}-in-files", l.rule_id),
            subject: format!("{}:{}", l.file, l.start_line),
            path: Some(l.file.clone()),
            line: Some(l.start_line),
            message: if l.description.is_empty() {
                format!("a {} in the code", l.rule_id)
            } else {
                l.description.clone()
            },
            evidence: vec![cut(&l.matched, 200)],
            fix: Some(
                "Treat it as leaked: revoke or rotate it where it was issued, then load it from the environment or a \
                 secret store instead of the code. Removing it from the file does not take it back."
                    .into(),
            ),
            references: vec!["CWE-798".into(), "OWASP A07:2021 - Identification and Authentication Failures".into()],
            fingerprint: tools::fingerprint(&["secrets", &l.rule_id, &l.file, &l.matched]),
            status: None,
        });
    }
    // The same secret is in many commits; one finding per file and rule that is no longer in the files.
    let mut seen = std::collections::BTreeSet::new();
    for l in history {
        if in_files.contains_key(&(l.file.clone(), l.rule_id.clone()))
            || !seen.insert((l.file.clone(), l.rule_id.clone()))
        {
            continue;
        }
        let commit: String = l.commit.chars().take(10).collect();
        let day: String = l.date.chars().take(10).collect();
        findings.push(Finding {
            layer: "secrets",
            severity: Severity::High,
            rule: format!("{}-in-history", l.rule_id),
            subject: format!("{}:{} (commit {commit})", l.file, l.start_line),
            path: Some(l.file.clone()),
            line: Some(l.start_line),
            message: "a secret removed from the files but still in the git history, where anyone with a copy of the repo can read it".into(),
            evidence: vec![cut(&l.matched, 200), format!("committed in {commit} on {day}")],
            fix: Some(
                "Revoke or rotate it where it was issued: it has been readable by everyone with a clone since that \
                 commit. Rewriting history (git filter-repo) does not reach copies already made."
                    .into(),
            ),
            references: vec!["CWE-798".into(), "CWE-540".into()],
            fingerprint: tools::fingerprint(&["secrets-history", &l.rule_id, &l.file, &l.matched]),
            status: None,
        });
    }
    findings.sort_by_key(|f| f.severity);
    Triage { findings }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leak(rule: &str, file: &str, commit: &str) -> Leak {
        serde_json::from_value(serde_json::json!({
            "RuleID": rule, "Description": "d", "File": file, "StartLine": 3, "Commit": commit,
            "Date": "2026-11-28T04:53:44Z", "Match": "key = \"REDACTED\"", "Secret": "REDACTED"}))
        .unwrap()
    }

    #[test]
    fn a_secret_still_in_the_files_and_one_only_in_history_are_told_apart() {
        let now = [leak("generic-api-key", "config/settings.py", ""), leak("aws-access-token", "deploy/env", "")];
        let history = [
            leak("generic-api-key", "config/settings.py", "2ef793ad6b7732a1"),
            leak("generic-api-key", "config/old_mail.py", "2ef793ad6b7732a1"),
            leak("generic-api-key", "config/old_mail.py", "1111111111111111"),
        ];
        let t = triage(&now, &history);
        let got: Vec<_> = t.findings.iter().map(|f| (f.rule.as_str(), f.severity)).collect();
        assert_eq!(
            got,
            [
                ("aws-access-token-in-files", Severity::Critical),
                ("generic-api-key-in-files", Severity::High),
                ("generic-api-key-in-history", Severity::High),
            ],
            "one history finding per file, none for what is still in the files"
        );
        let old = &t.findings[2];
        assert_eq!(old.subject, "config/old_mail.py:3 (commit 2ef793ad6b)");
        assert_eq!(old.evidence[1], "committed in 2ef793ad6b on 2026-11-28");
        assert!(t
            .findings
            .iter()
            .all(|f| f.evidence.iter().all(|e| !e.contains("REDACTED\"") || e.contains("\"REDACTED\""))));
    }
}
