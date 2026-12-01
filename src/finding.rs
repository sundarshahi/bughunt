//! One shape for what every layer reports.

use serde::{Deserialize, Serialize};

/// Most serious first, so sorting by severity puts what matters at the top.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Exploitable from outside with serious impact: a known critical vulnerability, a live secret.
    Critical,
    High,
    Medium,
    Low,
}

impl Severity {
    pub const ALL: [Severity; 4] = [Severity::Critical, Severity::High, Severity::Medium, Severity::Low];

    /// The CVSS bands (FIRST's qualitative scale), for findings that carry a score.
    pub fn from_cvss(score: f64) -> Severity {
        match score {
            s if s >= 9.0 => Severity::Critical,
            s if s >= 7.0 => Severity::High,
            s if s >= 4.0 => Severity::Medium,
            _ => Severity::Low,
        }
    }

    pub fn word(self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Finding {
    /// scan, deps, secrets, infra, api, web, ai or fuzz
    pub layer: &'static str,
    pub severity: Severity,
    pub rule: String,
    /// Where: `path:line`, an API operation, or a fuzz target.
    pub subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
    #[serde(default)]
    pub message: String,
    /// The code line, the command that reproduces it, the line that panicked.
    #[serde(default)]
    pub evidence: Vec<String>,
    /// What to do about it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
    /// Weakness ids (CWE-89), a published score (CVSS 9.8) and links that explain the rule.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<String>,
    /// Same finding, same value, even when the line moves.
    pub fingerprint: String,
    /// Against an earlier report (`--compare`): "new" or "still open".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<&'static str>,
}

/// A finding from the earlier report that this run did not find again.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Fixed {
    pub severity: Severity,
    pub rule: String,
    pub subject: String,
    pub fingerprint: String,
}

#[derive(Serialize, Deserialize, Default, Debug)]
#[serde(default)]
pub struct Suppressed {
    pub noise: usize,
    /// Security rules that flag every use of a common construct.
    pub broad: usize,
    pub not_shipped: usize,
    pub baseline: usize,
    /// Security flags rated low: unlikely to be exploitable, or little harm if they were.
    pub low: usize,
}

/// What one layer did, in plain lines: what ran and how much of the target it really reached.
#[derive(Serialize, Deserialize, Debug)]
pub struct Section {
    pub layer: &'static str,
    pub title: String,
    /// False when the layer could not run. That is never the same as finding nothing.
    pub ran: bool,
    #[serde(default)]
    pub lines: Vec<String>,
}

/// Findings a person read and left out of a report, with the reason.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Reviewed {
    /// "false positive", "does not apply here" or "accepted risk".
    pub verdict: String,
    pub note: String,
    pub count: usize,
    /// The rules they came from, and the first places.
    pub what: String,
}

/// Who a written report is for and from: what its cover page says.
#[derive(Serialize, Deserialize, Clone, Default, Debug, PartialEq)]
#[serde(default)]
pub struct Engagement {
    pub client: Option<String>,
    pub title: Option<String>,
    pub author: Option<String>,
    /// How the report may be shared: "Confidential".
    pub classification: Option<String>,
    /// The report's own version: "1.0", "Draft".
    pub version: Option<String>,
    /// The days the testing ran, when the report is made from several runs.
    pub period: Option<String>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Report {
    pub tool: &'static str,
    pub version: &'static str,
    pub command: &'static str,
    pub target: String,
    /// The day the report was made (UTC).
    pub generated: String,
    #[serde(default)]
    pub sections: Vec<Section>,
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub suppressed: Suppressed,
    /// Folder with the logs and raw tool output.
    #[serde(default)]
    pub logs: String,
    /// The earlier report this one was compared with, and what it had that this run did not find.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compared_with: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fixed: Vec<Fixed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engagement: Option<Engagement>,
    /// What a person read and left out, from `bughunt report --reviewed`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reviewed: Vec<Reviewed>,
    /// The permission a host outside this machine was attacked under, from the scope file.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authorised: Vec<String>,
    /// The exit status, when the command decides it differently (the lab: by what it missed).
    #[serde(skip)]
    pub exit: Option<u8>,
}

impl Report {
    pub fn new(command: &'static str, target: String, logs: String) -> Self {
        Report {
            tool: "bughunt",
            version: env!("CARGO_PKG_VERSION"),
            command,
            target,
            generated: crate::tools::today(),
            sections: Vec::new(),
            findings: Vec::new(),
            suppressed: Suppressed::default(),
            logs,
            compared_with: None,
            fixed: Vec::new(),
            engagement: None,
            authorised: Vec::new(),
            reviewed: Vec::new(),
            exit: None,
        }
    }

    /// A saved JSON report, read back.
    // ponytail: the text stays in memory until the program ends, because the report's fixed words
    // (its layers, its command) are borrowed from it. Fine for one command; not for a server.
    pub fn read(text: String) -> serde_json::Result<Report> {
        serde_json::from_str(Box::leak(text.into_boxed_str()))
    }

    /// Starts a section; `say` then adds lines to it.
    pub fn open(&mut self, layer: &'static str, title: &str) {
        self.sections.push(Section { layer, title: title.to_string(), ran: true, lines: Vec::new() });
    }

    pub fn say(&mut self, line: impl Into<String>) {
        if self.sections.is_empty() {
            self.open(self.command, self.command);
        }
        if let Some(section) = self.sections.last_mut() {
            section.lines.push(line.into());
        }
    }

    /// Records a layer that could not run, with the reason.
    pub fn could_not_run(&mut self, layer: &'static str, title: &str, why: impl Into<String>) {
        self.sections.push(Section { layer, title: title.to_string(), ran: false, lines: vec![why.into()] });
    }

    pub fn incomplete(&self) -> bool {
        self.sections.iter().any(|s| !s.ran)
    }

    /// Records the permission a run was made under, once.
    pub fn under(&mut self, permission: String) {
        if !self.authorised.contains(&permission) {
            self.authorised.push(permission);
        }
    }

    /// Adds another layer's report to this one.
    pub fn absorb(&mut self, other: Report) {
        other.authorised.iter().for_each(|p| self.under(p.clone()));
        self.sections.extend(other.sections);
        self.findings.extend(other.findings);
        self.suppressed.noise += other.suppressed.noise;
        self.suppressed.broad += other.suppressed.broad;
        self.suppressed.not_shipped += other.suppressed.not_shipped;
        self.suppressed.baseline += other.suppressed.baseline;
        self.suppressed.low += other.suppressed.low;
    }

    /// Marks each finding new or still open against an earlier JSON report, and lists what that
    /// report had that this run did not find. Only layers that ran this time can mark something
    /// fixed: a finding from a layer that did not run is unknown, not fixed.
    pub fn compare(&mut self, earlier: &str, name: String) -> crate::Result<()> {
        #[derive(Deserialize)]
        struct Old {
            layer: String,
            severity: Severity,
            rule: String,
            subject: String,
            fingerprint: String,
        }
        #[derive(Deserialize)]
        struct OldReport {
            findings: Vec<Old>,
        }
        let old: OldReport = serde_json::from_str(earlier)
            .map_err(|e| format!("{name} is not a bughunt JSON report (--format json): {e}"))?;
        let before: std::collections::HashSet<&str> = old.findings.iter().map(|f| f.fingerprint.as_str()).collect();
        let now: std::collections::HashSet<String> = self.findings.iter().map(|f| f.fingerprint.clone()).collect();
        for f in &mut self.findings {
            f.status = Some(if before.contains(f.fingerprint.as_str()) { "still open" } else { "new" });
        }
        let ran: std::collections::HashSet<&str> = self.sections.iter().filter(|s| s.ran).map(|s| s.layer).collect();
        self.fixed = old
            .findings
            .into_iter()
            .filter(|f| !now.contains(&f.fingerprint) && ran.contains(f.layer.as_str()))
            .map(|f| Fixed { severity: f.severity, rule: f.rule, subject: f.subject, fingerprint: f.fingerprint })
            .collect();
        self.fixed.sort_by_key(|f| f.severity);
        self.compared_with = Some(name);
        Ok(())
    }

    /// The exit status: 0 nothing found, 1 findings, 2 could not run in whole or in part.
    pub fn status(&self) -> u8 {
        match self.exit {
            Some(code) => code,
            None if !self.findings.is_empty() => 1,
            None if self.incomplete() => 2,
            None => 0,
        }
    }

    pub fn count(&self, s: Severity) -> usize {
        self.findings.iter().filter(|f| f.severity == s).count()
    }

    /// The most serious severity found, if any.
    pub fn worst(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(layer: &'static str, fingerprint: &str, severity: Severity) -> Finding {
        Finding {
            layer,
            severity,
            rule: format!("rule-{fingerprint}"),
            subject: "s".into(),
            path: None,
            line: None,
            message: String::new(),
            evidence: vec![],
            fix: None,
            references: vec![],
            fingerprint: fingerprint.into(),
            status: None,
        }
    }

    #[test]
    fn a_retest_says_what_is_new_still_open_and_fixed() {
        let earlier = r#"{"findings": [
            {"layer": "scan", "severity": "high", "rule": "sqli", "subject": "a.rb:1", "fingerprint": "aa"},
            {"layer": "scan", "severity": "critical", "rule": "rce", "subject": "b.rb:2", "fingerprint": "bb"},
            {"layer": "api", "severity": "high", "rule": "login", "subject": "GET /x", "fingerprint": "cc"}]}"#;
        let mut r = Report::new("audit", "shop".into(), "/tmp".into());
        r.open("scan", "Read the code");
        r.could_not_run("api", "Attack the API", "uvx is not installed");
        r.findings = vec![finding("scan", "aa", Severity::High), finding("scan", "dd", Severity::Low)];
        r.compare(earlier, "last.json".into()).unwrap();
        let status: Vec<_> = r.findings.iter().map(|f| f.status.unwrap()).collect();
        assert_eq!(status, ["still open", "new"]);
        // bb was fixed; cc is from a layer that did not run this time, so it is not called fixed.
        assert_eq!(r.fixed.iter().map(|f| f.fingerprint.as_str()).collect::<Vec<_>>(), ["bb"]);
        assert!(r.compare("{}", "x.json".into()).unwrap_err().contains("not a bughunt JSON report"));
    }

    #[test]
    fn cvss_scores_map_to_the_usual_bands() {
        let got: Vec<_> = [9.8, 9.0, 8.1, 7.0, 5.3, 4.0, 3.9, 0.0].map(Severity::from_cvss).into_iter().collect();
        use Severity::*;
        assert_eq!(got, [Critical, Critical, High, High, Medium, Medium, Low, Low]);
    }
}
