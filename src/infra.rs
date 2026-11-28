//! Infrastructure as code: containers, Kubernetes, cloud templates (trivy), and CI workflows
//! (zizmor). These files decide who can reach what and with which rights.

use crate::finding::{Finding, Report, Severity};
use crate::tools::{self, cut};
use crate::{Ctx, Result};
use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};

/// The version whose output this was written against and tested with.
const ZIZMOR: &str = "zizmor@1.33.1";

#[derive(clap::Args)]
pub struct Args {
    /// The repo to check
    pub repo: PathBuf,
}

pub fn run(a: &Args, ctx: &Ctx) -> Result<Report> {
    let repo = a.repo.canonicalize().ok().filter(|p| p.is_dir());
    let repo = repo.ok_or_else(|| format!("{} is not a directory", a.repo.display()))?;
    let name = tools::dir_name(&repo);
    let out = ctx.out_dir.join(&name).join("infra");
    fs::create_dir_all(&out).map_err(|e| format!("could not create {}: {e}", out.display()))?;
    let out = out.canonicalize().map_err(|e| e.to_string())?;
    let mut report = Report::new("infra", name, out.display().to_string());

    report.open("infra", "Infrastructure: containers and cloud");
    match tools::need("trivy").and_then(|_| trivy(&repo, &out)) {
        Ok(found) => {
            report.say(format!("{} configuration files read; {} problems", found.files, found.findings.len()));
            report.findings.extend(found.findings);
        }
        Err(why) => {
            report.sections.pop();
            report.could_not_run("infra", "Infrastructure: containers and cloud", why);
        }
    }

    let workflows = repo.join(".github/workflows");
    if workflows.is_dir() {
        report.open("infra", "Infrastructure: CI workflows");
        match tools::need("uvx").and_then(|_| zizmor(&repo, &out)) {
            Ok(found) => {
                report.say(format!("{} workflow files read; {} problems", found.files, found.findings.len()));
                report.findings.extend(found.findings);
            }
            Err(why) => {
                report.sections.pop();
                report.could_not_run("infra", "Infrastructure: CI workflows", why);
            }
        }
    }
    report.findings.sort_by_key(|f| f.severity);
    Ok(report)
}

pub struct Found {
    pub findings: Vec<Finding>,
    pub files: usize,
}

// ---------------------------------------------------------------- trivy

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct TrivyReport {
    #[serde(default)]
    results: Vec<TrivyResult>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TrivyResult {
    target: String,
    #[serde(default)]
    misconfigurations: Vec<Misconfig>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Misconfig {
    #[serde(rename = "ID", default)]
    id: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    resolution: String,
    #[serde(default)]
    severity: String,
    #[serde(rename = "PrimaryURL", default)]
    primary_url: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    cause_metadata: Cause,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "PascalCase")]
struct Cause {
    #[serde(default)]
    start_line: u64,
}

fn trivy(repo: &Path, out: &Path) -> Result<Found> {
    let json = out.join("trivy.json");
    let log = out.join("trivy.log");
    let _ = fs::remove_file(&json);
    // A repo's own .trivyignore must not hide anything: an empty one of ours is named.
    let ignore = out.join("trivyignore");
    fs::write(&ignore, "").map_err(|e| e.to_string())?;
    let mut cmd = tools::niced("trivy");
    cmd.current_dir(out)
        .args(["config", "--quiet", "--format", "json", "--exit-code", "0", "--ignorefile"])
        .arg(&ignore);
    cmd.arg("--output").arg(&json).arg(repo);
    if !tools::run_logged(&mut cmd, &log)? {
        return Err(format!("trivy stopped with an error; see {}", log.display()));
    }
    let text = fs::read_to_string(&json).map_err(|_| format!("trivy wrote no result; see {}", log.display()))?;
    let raw: TrivyReport = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", json.display()))?;
    Ok(trivy_triage(raw))
}

pub fn trivy_triage(raw: TrivyReport) -> Found {
    let files = raw.results.len();
    let mut findings = Vec::new();
    for r in raw.results {
        for m in r.misconfigurations.into_iter().filter(|m| m.status.is_empty() || m.status == "FAIL") {
            let severity = match m.severity.as_str() {
                "CRITICAL" => Severity::Critical,
                "HIGH" => Severity::High,
                "MEDIUM" => Severity::Medium,
                _ => Severity::Low,
            };
            let line = m.cause_metadata.start_line.max(1);
            let mut refs = vec![m.id.clone()];
            if m.primary_url.starts_with("https://") {
                refs.push(m.primary_url.clone());
            }
            findings.push(Finding {
                layer: "infra",
                severity,
                rule: format!("{}-{}", m.id.to_lowercase(), slug(&m.title)),
                subject: format!("{}:{line}", r.target),
                path: Some(r.target.clone()),
                line: Some(line),
                message: m.title.clone(),
                evidence: vec![cut(&m.message, 300)],
                fix: (!m.resolution.is_empty()).then(|| m.resolution.clone()),
                references: refs,
                fingerprint: tools::fingerprint(&["infra", &m.id, &r.target, &m.message]),
                status: None,
            });
        }
    }
    Found { findings, files }
}

// ---------------------------------------------------------------- zizmor

#[derive(Deserialize)]
pub struct ZizmorFinding {
    ident: String,
    desc: String,
    #[serde(default)]
    url: String,
    determinations: Determinations,
    #[serde(default)]
    locations: Vec<Location>,
}

#[derive(Deserialize)]
struct Determinations {
    severity: String,
    confidence: String,
}

#[derive(Deserialize)]
struct Location {
    symbolic: Symbolic,
    concrete: Concrete,
}

#[derive(Deserialize)]
struct Symbolic {
    key: serde_json::Value,
    #[serde(default)]
    annotation: String,
}

#[derive(Deserialize)]
struct Concrete {
    location: Span,
    #[serde(default)]
    feature: String,
}

#[derive(Deserialize)]
struct Span {
    start_point: Point,
}

#[derive(Deserialize)]
struct Point {
    row: u64,
}

fn zizmor(repo: &Path, out: &Path) -> Result<Found> {
    let json = out.join("zizmor.json");
    let log = out.join("zizmor.log");
    // Offline: nothing about the repo is looked up online. --no-config: the repo's own zizmor
    // settings, which can switch audits off, are not used.
    let mut cmd = tools::niced("uvx");
    // The auditor persona also reports what the default one keeps quiet (such as write-all
    // permissions); its less certain findings are ranked lower below.
    cmd.current_dir(repo).args([
        "--quiet",
        ZIZMOR,
        "--offline",
        "--no-config",
        "--persona",
        "auditor",
        "--format",
        "json",
        ".",
    ]);
    let file = fs::File::create(&json).map_err(|e| format!("could not write {}: {e}", json.display()))?;
    let err = fs::File::create(&log).map_err(|e| format!("could not write {}: {e}", log.display()))?;
    let status = cmd
        .stdin(std::process::Stdio::null())
        .stdout(file)
        .stderr(err)
        .status()
        .map_err(|e| format!("could not start zizmor: {e}"))?;
    // zizmor exits 0 when it finds nothing and 10 to 14 when it finds something.
    let code = status.code().unwrap_or(-1);
    if code != 0 && !(10..=14).contains(&code) {
        return Err(format!("zizmor stopped with exit status {code}; see {}", log.display()));
    }
    let raw: Vec<ZizmorFinding> =
        serde_json::from_str(&tools::read_lossy(&json)).map_err(|e| format!("{}: {e}", json.display()))?;
    let files = tools::read_lossy(&log).matches("completed").count();
    Ok(zizmor_triage(raw, files))
}

pub fn zizmor_triage(raw: Vec<ZizmorFinding>, files: usize) -> Found {
    let mut findings = Vec::new();
    for z in raw {
        let severity = match (z.determinations.severity.as_str(), z.determinations.confidence.as_str()) {
            ("Informational", _) => continue,
            ("High", "High" | "Medium") => Severity::High,
            ("High", _) | ("Medium", _) => Severity::Medium,
            _ => Severity::Low,
        };
        let Some(at) = z.locations.first() else { continue };
        let path =
            at.symbolic.key["Local"]["verbatim_path"].as_str().unwrap_or("").trim_start_matches("./").to_string();
        let line = at.concrete.location.start_point.row + 1;
        let mut evidence = vec![];
        if !at.symbolic.annotation.is_empty() && !at.symbolic.annotation.starts_with("this ") {
            evidence.push(cut(&at.symbolic.annotation, 200));
        }
        evidence.extend(at.concrete.feature.lines().next().map(|l| cut(l.trim(), 200)));
        let mut refs = vec![];
        if z.url.starts_with("https://") {
            refs.push(z.url.clone());
        }
        findings.push(Finding {
            layer: "infra",
            severity,
            rule: format!("workflow-{}", z.ident),
            subject: format!("{path}:{line}"),
            path: Some(path.clone()),
            line: Some(line),
            message: z.desc.clone(),
            evidence,
            fix: Some(workflow_fix(&z.ident).to_string()),
            references: refs,
            fingerprint: tools::fingerprint(&["workflow", &z.ident, &path, &at.concrete.feature]),
            status: None,
        });
    }
    Found { findings, files }
}

fn workflow_fix(ident: &str) -> &'static str {
    match ident {
        "template-injection" => {
            "Pass the value through an environment variable (env: TITLE: ${{ … }}) and use \"$TITLE\" in the script, \
             so it is data and never code."
        }
        "dangerous-triggers" => {
            "Use pull_request instead. If the workflow must use pull_request_target, never check out or run the pull \
             request's code in it."
        }
        "excessive-permissions" => {
            "Set permissions: contents: read at the top, and grant more only to the job that needs it."
        }
        "unpinned-uses" => "Pin each action to a full commit SHA, with the version in a comment beside it.",
        "artipacked" => "Set persist-credentials: false on actions/checkout, so the token is not left on disk.",
        _ => "See the linked explanation; change the workflow so the problem cannot be reached from a pull request.",
    }
}

fn slug(text: &str) -> String {
    let s: String =
        text.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect();
    s.split('-').filter(|p| !p.is_empty()).take(6).collect::<Vec<_>>().join("-")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn workflow_problems_are_ranked_by_severity_and_confidence() {
        let z = |ident: &str, sev: &str, conf: &str| {
            json!({"ident": ident, "desc": format!("{ident} desc"), "url": "https://docs.zizmor.sh/audits/#x",
                "determinations": {"severity": sev, "confidence": conf},
                "locations": [{"symbolic": {"key": {"Local": {"verbatim_path": "./.github/workflows/preview.yml"}}, "annotation": "here"},
                    "concrete": {"location": {"start_point": {"row": 11, "column": 8}}, "feature": "run: echo ${{ x }}\nmore"}}]})
        };
        let raw: Vec<ZizmorFinding> = serde_json::from_value(json!([
            z("template-injection", "High", "High"),
            z("artipacked", "Medium", "Low"),
            z("anonymous-definition", "Informational", "High"),
            z("concurrency-limits", "Low", "High"),
        ]))
        .unwrap();
        let f = zizmor_triage(raw, 1).findings;
        let got: Vec<_> = f.iter().map(|f| (f.rule.as_str(), f.severity)).collect();
        assert_eq!(
            got,
            [
                ("workflow-template-injection", Severity::High),
                ("workflow-artipacked", Severity::Medium),
                ("workflow-concurrency-limits", Severity::Low)
            ]
        );
        assert_eq!(
            (f[0].subject.as_str(), f[0].evidence[1].as_str()),
            (".github/workflows/preview.yml:12", "run: echo ${{ x }}")
        );
        assert!(f[0].fix.as_deref().unwrap().contains("environment variable"));
    }

    #[test]
    fn a_misconfiguration_keeps_its_place_severity_and_fix() {
        let raw: TrivyReport = serde_json::from_value(json!({"Results": [
            {"Target": "deploy/Dockerfile", "Misconfigurations": [
                {"ID": "DS-0002", "Title": "Image user should not be 'root'", "Message": "Specify at least 1 USER command",
                 "Resolution": "Add 'USER <non root user name>' line to the Dockerfile", "Severity": "HIGH",
                 "PrimaryURL": "https://avd.aquasec.com/misconfig/ds-0002", "Status": "FAIL", "CauseMetadata": {"StartLine": 0}},
                {"ID": "DS-0026", "Title": "No HEALTHCHECK", "Message": "m", "Severity": "LOW", "Status": "PASS"}]},
            {"Target": "deploy/k8s/shop.yaml", "Misconfigurations": [
                {"ID": "KSV-0017", "Title": "Privileged", "Message": "Container 'shop' should set 'securityContext.privileged' to false",
                 "Severity": "HIGH", "Status": "FAIL", "CauseMetadata": {"StartLine": 21}}]}]}))
        .unwrap();
        let found = trivy_triage(raw);
        assert_eq!(found.files, 2);
        let got: Vec<_> = found.findings.iter().map(|f| (f.subject.as_str(), f.severity)).collect();
        assert_eq!(
            got,
            [("deploy/Dockerfile:1", Severity::High), ("deploy/k8s/shop.yaml:21", Severity::High)],
            "a passed check is not a finding"
        );
        assert_eq!(found.findings[0].rule, "ds-0002-image-user-should-not-be-root");
        assert_eq!(found.findings[0].fix.as_deref(), Some("Add 'USER <non root user name>' line to the Dockerfile"));
    }
}
