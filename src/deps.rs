//! Known-vulnerable packages: the libraries a repo uses that have published vulnerabilities,
//! read from its lockfiles and manifests by osv-scanner against the OSV database.

use crate::finding::{Finding, Report, Severity};
use crate::tools::{self, cut};
use crate::{Ctx, Result};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(clap::Args)]
pub struct Args {
    /// The repo whose dependencies to check
    pub repo: PathBuf,
    /// Check against a downloaded copy of the database, so no package name leaves this machine
    /// (the copy is fetched on first use)
    #[arg(long)]
    pub offline: bool,
}

#[derive(Deserialize)]
pub struct Raw {
    #[serde(default)]
    results: Vec<Source>,
}

#[derive(Deserialize)]
struct Source {
    source: SourceInfo,
    #[serde(default)]
    packages: Vec<Package>,
}

#[derive(Deserialize)]
struct SourceInfo {
    path: String,
}

#[derive(Deserialize)]
struct Package {
    package: PackageInfo,
    #[serde(default)]
    vulnerabilities: Vec<Vuln>,
    #[serde(default)]
    groups: Vec<Group>,
}

#[derive(Deserialize)]
struct PackageInfo {
    name: String,
    version: String,
    ecosystem: String,
}

#[derive(Deserialize)]
struct Vuln {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    affected: Vec<Affected>,
}

#[derive(Deserialize)]
struct Affected {
    #[serde(default)]
    ranges: Vec<Range>,
}

#[derive(Deserialize)]
struct Range {
    #[serde(default)]
    events: Vec<BTreeMap<String, String>>,
}

#[derive(Deserialize)]
struct Group {
    #[serde(default)]
    ids: Vec<String>,
    #[serde(default)]
    max_severity: String,
}

pub fn run(a: &Args, ctx: &Ctx) -> Result<Report> {
    let repo = a.repo.canonicalize().ok().filter(|p| p.is_dir());
    let repo = repo.ok_or_else(|| format!("{} is not a directory", a.repo.display()))?;
    tools::need("osv-scanner")?;
    let name = tools::dir_name(&repo);
    let out = ctx.out_dir.join(&name).join("deps");
    fs::create_dir_all(&out).map_err(|e| format!("could not create {}: {e}", out.display()))?;
    let mut report = Report::new("deps", name, out.display().to_string());
    report.open("deps", "Known-vulnerable packages");

    // The repo's own osv-scanner.toml can ignore any vulnerability; an empty one of ours overrides it.
    let config = out.join("osv-scanner.toml");
    fs::write(&config, "").map_err(|e| format!("could not write {}: {e}", config.display()))?;
    let json = out.join("osv.json");
    let log = out.join("osv.log");
    let _ = fs::remove_file(&json);
    let mut cmd = tools::niced("osv-scanner");
    cmd.args(["scan", "source", "--recursive", "--format", "json", "--output-file"]).arg(&json);
    cmd.arg("--config").arg(&config);
    if a.offline {
        cmd.args(["--offline-vulnerabilities", "--download-offline-databases", "--no-resolve"]);
    }
    cmd.arg(&repo);
    let status = run_status(&mut cmd, &log)?;
    match status {
        0 | 1 => {}
        128 if tools::read_lossy(&log).contains("No package sources found") => {
            report.say("no dependency files found (lockfiles, manifests): nothing to check");
            return Ok(report);
        }
        n => return Err(format!("osv-scanner stopped with exit status {n}; see {}", log.display())),
    }
    let text = fs::read_to_string(&json).map_err(|_| format!("osv-scanner wrote no result; see {}", log.display()))?;
    let raw: Raw = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", json.display()))?;
    let t = triage(raw, &repo);
    report.say(format!(
        "{} packages read from {} files; {} have published vulnerabilities ({} vulnerabilities in all)",
        t.packages,
        t.files,
        t.findings.len(),
        t.vulns
    ));
    if a.offline {
        report.say("checked against a downloaded copy of the OSV database: no package name left this machine");
    } else {
        report.say("package names and versions were checked against the OSV database (osv.dev); no code was sent");
    }
    report.findings = t.findings;
    Ok(report)
}

/// Exit status, with everything printed going to the log.
fn run_status(cmd: &mut Command, log: &Path) -> Result<i32> {
    let file = fs::File::create(log).map_err(|e| format!("could not write {}: {e}", log.display()))?;
    let err = file.try_clone().map_err(|e| e.to_string())?;
    let status = tools::wait(cmd.stdin(std::process::Stdio::null()).stdout(file).stderr(err), u64::MAX)?;
    Ok(status.and_then(|s| s.code()).unwrap_or(-1))
}

pub struct Triage {
    pub findings: Vec<Finding>,
    pub packages: usize,
    pub files: usize,
    pub vulns: usize,
}

/// `2.10` and `2.10.0` are one version.
fn same_version(v: &str) -> String {
    let mut parts: Vec<&str> = v.split('.').collect();
    while parts.len() > 1 && parts.last() == Some(&"0") {
        parts.pop();
    }
    parts.join(".")
}

/// A loose order for version strings: numbers compare as numbers, anything else as text.
fn version_key(v: &str) -> Vec<(u64, String)> {
    v.split(['.', '-', '+'])
        .map(|p| {
            let digits: String = p.chars().take_while(|c| c.is_ascii_digit()).collect();
            (digits.parse().unwrap_or(0), p[digits.len()..].to_string())
        })
        .collect()
}

/// The lowest version that fixes `v` for this vulnerability: the first `fixed` above the version in use.
fn fixed_above(v: &Vuln, current: &str) -> Option<String> {
    let now = version_key(current);
    v.affected
        .iter()
        .flat_map(|a| &a.ranges)
        .flat_map(|r| &r.events)
        .filter_map(|e| e.get("fixed"))
        .filter(|f| version_key(f) > now)
        .min_by_key(|f| version_key(f))
        .cloned()
}

pub fn triage(raw: Raw, repo: &Path) -> Triage {
    struct Seen {
        ecosystem: String,
        name: String,
        version: String,
        files: Vec<String>,
        severity: f64,
        ids: Vec<(f64, String, String)>,
        fix: Option<String>,
        count: usize,
    }
    let mut by_package: BTreeMap<(String, String, String), Seen> = BTreeMap::new();
    let mut files = std::collections::BTreeSet::new();
    let mut packages = std::collections::BTreeSet::new();
    let mut vulns = std::collections::BTreeSet::new();
    for source in raw.results {
        let rel = Path::new(&source.source.path)
            .strip_prefix(repo)
            .map(|p| p.display().to_string())
            .unwrap_or(source.source.path.clone());
        files.insert(rel.clone());
        for p in source.packages {
            let key = (p.package.ecosystem.clone(), p.package.name.to_lowercase(), same_version(&p.package.version));
            packages.insert(key.clone());
            if p.vulnerabilities.is_empty() {
                continue;
            }
            let seen = by_package.entry(key).or_insert_with(|| Seen {
                ecosystem: p.package.ecosystem.clone(),
                name: p.package.name.clone(),
                version: p.package.version.clone(),
                files: vec![],
                // Unknown until a group says otherwise.
                severity: -1.0,
                ids: vec![],
                fix: None,
                count: 0,
            });
            if !seen.files.contains(&rel) {
                seen.files.push(rel.clone());
            }
            let summaries: BTreeMap<&str, (&str, Vec<&str>)> = p
                .vulnerabilities
                .iter()
                .map(|v| (v.id.as_str(), (v.summary.as_str(), v.aliases.iter().map(String::as_str).collect())))
                .collect();
            for g in &p.groups {
                let score: f64 = g.max_severity.parse().unwrap_or(-1.0);
                // Show the CVE name where there is one: it is what people search for.
                let mut names: Vec<&str> = g.ids.iter().map(String::as_str).collect();
                for id in &g.ids {
                    names.extend(summaries.get(id.as_str()).map(|s| s.1.clone()).unwrap_or_default());
                }
                let Some(first) = g.ids.first() else { continue };
                let shown = names.iter().find(|n| n.starts_with("CVE-")).copied().unwrap_or(first).to_string();
                let what = summaries.get(first.as_str()).map(|s| s.0).unwrap_or("");
                vulns.insert(shown.clone());
                if !seen.ids.iter().any(|(_, id, _)| id == &shown) {
                    seen.ids.push((score, shown, what.to_string()));
                    seen.count += 1;
                }
                seen.severity = seen.severity.max(score);
            }
            for v in &p.vulnerabilities {
                if let Some(f) = fixed_above(v, &p.package.version) {
                    if seen.fix.as_ref().is_none_or(|have| version_key(&f) > version_key(have)) {
                        seen.fix = Some(f);
                    }
                }
            }
        }
    }
    let mut findings: Vec<Finding> = by_package
        .into_values()
        .map(|mut p| {
            p.ids.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
            // A package with no published score is not assumed harmless.
            let severity = if p.severity < 0.0 { Severity::Medium } else { Severity::from_cvss(p.severity) };
            let mut evidence: Vec<String> = p
                .ids
                .iter()
                .take(5)
                .map(|(score, id, what)| {
                    let s = if *score >= 0.0 { format!("{score:.1}") } else { "no score".into() };
                    cut(format!("{id} ({s}) {what}").trim(), 200)
                })
                .collect();
            if p.ids.len() > 5 {
                evidence.push(format!("and {} more", p.ids.len() - 5));
            }
            let fix = match &p.fix {
                Some(f) => format!(
                    "Upgrade {} to {f} or later, which fixes every vulnerability listed for {}, and run the tests. If it \
                     comes in through another package, upgrade that one.",
                    p.name, p.version
                ),
                None => format!("No fixed version of {} is published yet. Check whether the vulnerable part is used; if it is, replace the package or guard its input.", p.name),
            };
            let mut refs: Vec<String> =
                p.ids.iter().take(3).map(|(_, id, _)| format!("https://osv.dev/vulnerability/{id}")).collect();
            if p.severity >= 0.0 {
                refs.push(format!("CVSS {:.1}", p.severity));
            }
            Finding {
                layer: "deps",
                severity,
                rule: "vulnerable-package".into(),
                subject: format!("{} {} ({})", p.name, p.version, p.ecosystem),
                path: p.files.first().cloned(),
                line: Some(1),
                message: format!(
                    "{} {} has {} published vulnerabilit{}, the worst scored {}",
                    p.name,
                    p.version,
                    p.count,
                    if p.count == 1 { "y" } else { "ies" },
                    if p.severity < 0.0 { "nothing".to_string() } else { format!("{:.1} of 10", p.severity) }
                ),
                evidence,
                fix: Some(fix),
                references: refs,
                fingerprint: tools::fingerprint(&["deps", &p.ecosystem, &p.name.to_lowercase(), &same_version(&p.version)]),
                status: None,
            }
        })
        .collect();
    findings.sort_by_key(|f| f.severity);
    Triage { findings, packages: packages.len(), files: files.len(), vulns: vulns.len() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn vuln(id: &str, alias: &str, introduced: &str, fixed: &str) -> serde_json::Value {
        json!({"id": id, "aliases": [alias], "summary": format!("{id} summary"),
               "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"introduced": introduced}, {"fixed": fixed}]}]}]})
    }

    fn raw() -> Raw {
        serde_json::from_value(json!({"results": [
            {"source": {"path": "/repo/requirements.txt"}, "packages": [
                {"package": {"name": "Django", "version": "3.2.0", "ecosystem": "PyPI"},
                 "vulnerabilities": [vuln("PYSEC-1", "CVE-2021-1", "3.2", "3.2.5"), vuln("PYSEC-2", "CVE-2022-2", "3.2", "3.2.15")],
                 "groups": [{"ids": ["PYSEC-1"], "max_severity": "9.8"}, {"ids": ["PYSEC-2"], "max_severity": "5.3"}]},
                {"package": {"name": "fine", "version": "1.0", "ecosystem": "PyPI"}}]},
            // The same package, reached a second way: one finding, not two.
            {"source": {"path": "/repo/requirements.txt"}, "packages": [
                {"package": {"name": "django", "version": "3.2", "ecosystem": "PyPI"},
                 "vulnerabilities": [vuln("PYSEC-1", "CVE-2021-1", "3.2", "3.2.5")],
                 "groups": [{"ids": ["PYSEC-1"], "max_severity": "9.8"}]},
                {"package": {"name": "urllib3", "version": "1.23", "ecosystem": "PyPI"},
                 "vulnerabilities": [vuln("GHSA-x", "GHSA-x", "1.0", "1.26.5")],
                 "groups": [{"ids": ["GHSA-x"], "max_severity": ""}]}]}]}))
        .unwrap()
    }

    #[test]
    fn a_vulnerable_package_is_one_finding_rated_by_its_worst_vulnerability_with_the_version_that_fixes_all() {
        let t = triage(raw(), Path::new("/repo"));
        assert_eq!((t.packages, t.files), (3, 1));
        let got: Vec<_> = t.findings.iter().map(|f| (f.subject.as_str(), f.severity)).collect();
        assert_eq!(got, [("Django 3.2.0 (PyPI)", Severity::Critical), ("urllib3 1.23 (PyPI)", Severity::Medium)]);
        let django = &t.findings[0];
        assert_eq!(django.evidence[..2], ["CVE-2021-1 (9.8) PYSEC-1 summary", "CVE-2022-2 (5.3) PYSEC-2 summary"]);
        assert!(django.fix.as_deref().unwrap().starts_with("Upgrade Django to 3.2.15 or later"), "{:?}", django.fix);
        assert_eq!(django.path.as_deref(), Some("requirements.txt"));
        assert!(
            django.message.contains("2 published vulnerabilities, the worst scored 9.8 of 10"),
            "{}",
            django.message
        );
        assert!(django.references[0].starts_with("https://osv.dev/vulnerability/CVE-2021-1"));
        // No score is not "harmless".
        assert!(t.findings[1].message.ends_with("the worst scored nothing"));
    }

    #[test]
    fn versions_compare_as_numbers() {
        assert!(version_key("3.2.15") > version_key("3.2.5"));
        assert!(version_key("10.0") > version_key("9.9.9"));
        assert_eq!(same_version("2.10.0"), same_version("2.10"));
    }
}
