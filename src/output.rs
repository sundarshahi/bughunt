//! The report as text for people, JSON for scripts, or SARIF for code-scanning dashboards.

use crate::finding::{Finding, Report, Severity};
use crate::tools::cut;
use crate::Format;
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub fn render(report: &Report, format: Format) -> String {
    match format {
        Format::Text => text(report),
        Format::Json => pretty(&json!(report)),
        Format::Sarif => pretty(&sarif(report)),
    }
}

fn pretty(v: &Value) -> String {
    format!("{v:#}\n")
}

fn label(s: Severity) -> &'static str {
    match s {
        Severity::High => "HIGH",
        Severity::Medium => "MED",
    }
}

/// The last part of a dotted rule id: what a person recognises.
fn short(rule: &str) -> &str {
    rule.rsplit('.').next().unwrap_or(rule)
}

fn text(r: &Report) -> String {
    let mut out = String::new();
    for line in &r.summary {
        out.push_str(line);
        out.push('\n');
    }
    if !r.findings.is_empty() {
        let mut by_rule: BTreeMap<(Severity, &str), usize> = BTreeMap::new();
        for f in &r.findings {
            *by_rule.entry((f.severity, short(&f.rule))).or_default() += 1;
        }
        let mut rows: Vec<_> = by_rule.into_iter().collect();
        rows.sort_by(|a, b| a.0 .0.cmp(&b.0 .0).then(b.1.cmp(&a.1)));
        out.push('\n');
        for ((sev, rule), n) in rows {
            out.push_str(&format!("  {:<4} {n:>4}  {rule}\n", label(sev)));
        }
        out.push('\n');
        for f in &r.findings {
            let first = f.evidence.first().map(|e| format!("  | {}", cut(e, 110))).unwrap_or_default();
            out.push_str(&format!("{:<4} {:<34} {}{first}\n", label(f.severity), short(&f.rule), f.subject));
            for more in f.evidence.iter().skip(1) {
                out.push_str(&format!("     {}\n", cut(more, 220)));
            }
        }
    }
    out.push_str(&format!("logs: {}\n", r.logs));
    out
}

fn sarif(r: &Report) -> Value {
    let mut rules: BTreeMap<&str, &Finding> = BTreeMap::new();
    for f in &r.findings {
        rules.entry(&f.rule).or_insert(f);
    }
    let rules: Vec<Value> = rules
        .iter()
        .map(|(id, f)| json!({"id": id, "name": short(id), "shortDescription": {"text": cut(&f.message, 200)}}))
        .collect();
    let results: Vec<Value> = r
        .findings
        .iter()
        .map(|f| {
            let mut message = f.message.clone();
            if f.path.is_none() {
                message = format!("{}: {message}\n{}", f.subject, f.evidence.join("\n"));
            }
            let mut result = json!({
                "ruleId": f.rule,
                "level": if f.severity == Severity::High { "error" } else { "warning" },
                "message": {"text": message},
                "partialFingerprints": {"bughunt/v1": f.fingerprint},
                "properties": {"layer": f.layer},
            });
            if let (Some(path), Some(line)) = (&f.path, f.line) {
                result["locations"] = json!([{"physicalLocation": {
                    "artifactLocation": {"uri": path, "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": line},
                }}]);
            }
            result
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": r.tool, "version": r.version, "rules": rules}},
            "results": results,
        }],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> Report {
        let mut r = Report::new("scan", "shop".into(), "/tmp/out".into());
        r.summary.push("2 raw flags in 9 files".into());
        r.findings.push(Finding {
            layer: "scan",
            severity: Severity::High,
            rule: "ruby.rails.security.sql-injection".into(),
            subject: "app/models/order.rb:12".into(),
            path: Some("app/models/order.rb".into()),
            line: Some(12),
            message: "Built from user input".into(),
            evidence: vec!["Order.where(\"id = #{params[:id]}\")".into()],
            fingerprint: "00ff".into(),
        });
        r.findings.push(Finding {
            layer: "api",
            severity: Severity::High,
            rule: "server-error".into(),
            subject: "GET /api/orders".into(),
            path: None,
            line: None,
            message: "ST101 Server error".into(),
            evidence: vec!["[500] Internal Server Error".into(), "curl -X GET http://localhost/api/orders".into()],
            fingerprint: "00aa".into(),
        });
        r
    }

    #[test]
    fn text_names_the_rule_the_place_and_the_code() {
        let t = render(&report(), Format::Text);
        assert!(t.contains("HIGH sql-injection"), "{t}");
        assert!(t.contains("app/models/order.rb:12  | Order.where"), "{t}");
        assert!(t.contains("     curl -X GET"), "{t}");
        assert!(t.ends_with("logs: /tmp/out\n"), "{t}");
    }

    #[test]
    fn sarif_has_what_a_code_scanning_upload_needs() {
        let v: Value = serde_json::from_str(&render(&report(), Format::Sarif)).unwrap();
        let run = &v["runs"][0];
        assert_eq!(v["version"], "2.1.0");
        assert_eq!(run["tool"]["driver"]["name"], "bughunt");
        assert_eq!(run["tool"]["driver"]["rules"].as_array().unwrap().len(), 2);
        let scan = &run["results"][0];
        assert_eq!(scan["ruleId"], "ruby.rails.security.sql-injection");
        assert_eq!(scan["level"], "error");
        assert_eq!(scan["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "app/models/order.rb");
        assert_eq!(scan["locations"][0]["physicalLocation"]["region"]["startLine"], 12);
        assert_eq!(scan["partialFingerprints"]["bughunt/v1"], "00ff");
        let api = &run["results"][1];
        assert!(api.get("locations").is_none());
        assert!(api["message"]["text"].as_str().unwrap().contains("curl -X GET"));
    }

    #[test]
    fn json_keeps_every_field() {
        let v: Value = serde_json::from_str(&render(&report(), Format::Json)).unwrap();
        assert_eq!(v["command"], "scan");
        assert_eq!(v["findings"][0]["severity"], "high");
        assert_eq!(v["findings"][1]["evidence"][1], "curl -X GET http://localhost/api/orders");
        assert!(v["findings"][1].get("path").is_none());
    }
}
