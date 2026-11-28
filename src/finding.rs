//! One shape for what every layer reports.

use serde::Serialize;

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    High,
    Medium,
}

#[derive(Serialize, Clone, Debug)]
pub struct Finding {
    /// scan, api or fuzz
    pub layer: &'static str,
    pub severity: Severity,
    pub rule: String,
    /// Where: `path:line`, an API operation, or a fuzz target.
    pub subject: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
    pub message: String,
    /// The code line, the command that reproduces it, the line that panicked.
    pub evidence: Vec<String>,
    /// What to do about it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
    /// Weakness ids (CWE-89) and links that explain the rule.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<String>,
    /// Same finding, same value, even when the line moves.
    pub fingerprint: String,
}

#[derive(Serialize, Default, Debug)]
pub struct Suppressed {
    pub noise: usize,
    /// Security rules that flag every use of a common construct.
    pub broad: usize,
    pub not_shipped: usize,
    pub baseline: usize,
}

/// What one layer did, in plain lines: what ran and how much of the target it really reached.
#[derive(Serialize, Debug)]
pub struct Section {
    pub layer: &'static str,
    pub title: String,
    /// False when the layer could not run. That is never the same as finding nothing.
    pub ran: bool,
    pub lines: Vec<String>,
}

#[derive(Serialize, Debug)]
pub struct Report {
    pub tool: &'static str,
    pub version: &'static str,
    pub command: &'static str,
    pub target: String,
    /// The day the report was made (UTC).
    pub generated: String,
    pub sections: Vec<Section>,
    pub findings: Vec<Finding>,
    pub suppressed: Suppressed,
    /// Folder with the logs and raw tool output.
    pub logs: String,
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
        }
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

    /// Adds another layer's report to this one.
    pub fn absorb(&mut self, other: Report) {
        self.sections.extend(other.sections);
        self.findings.extend(other.findings);
        self.suppressed.noise += other.suppressed.noise;
        self.suppressed.broad += other.suppressed.broad;
        self.suppressed.not_shipped += other.suppressed.not_shipped;
        self.suppressed.baseline += other.suppressed.baseline;
    }
}
