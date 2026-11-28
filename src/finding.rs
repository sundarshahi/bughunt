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
    /// Same finding, same value, even when the line moves.
    pub fingerprint: String,
}

#[derive(Serialize, Default, Debug)]
pub struct Suppressed {
    pub noise: usize,
    pub not_shipped: usize,
    pub baseline: usize,
}

#[derive(Serialize, Debug)]
pub struct Report {
    pub tool: &'static str,
    pub version: &'static str,
    pub command: &'static str,
    pub target: String,
    /// What ran and how much of the target it really reached, in plain lines.
    pub summary: Vec<String>,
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
            summary: Vec::new(),
            findings: Vec::new(),
            suppressed: Suppressed::default(),
            logs,
        }
    }
}
