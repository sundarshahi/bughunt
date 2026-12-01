//! The report as text for people, JSON for scripts, SARIF for dashboards, or a written report
//! (Markdown, or one self-contained HTML page).

use crate::finding::{Engagement, Finding, Report, Severity};
use crate::report::{self, Covered, Issue, Proof};
use crate::tools::{cut, printable};
use crate::Format;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub fn render(report: &Report, format: Format) -> String {
    match format {
        Format::Text => text(report),
        Format::Json => pretty(&json!(report)),
        Format::Sarif => pretty(&sarif(report)),
        Format::Markdown => without_home(markdown(report)),
        // A PDF is the HTML page printed: `pdf` turns this into the file.
        Format::Html | Format::Pdf => without_home(html(report)),
    }
}

/// A report handed to someone else does not carry the tester's own folder names.
fn without_home(page: String) -> String {
    match std::env::var("HOME").ok().filter(|h| h.len() > 1) {
        Some(home) => page.replace(&home, "~"),
        None => page,
    }
}

fn pretty(v: &Value) -> String {
    format!("{v:#}\n")
}

pub fn label(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "CRIT",
        Severity::High => "HIGH",
        Severity::Medium => "MED",
        Severity::Low => "LOW",
    }
}

/// The last part of a dotted rule id: what a person recognises.
fn short(rule: &str) -> &str {
    rule.rsplit('.').next().unwrap_or(rule)
}

pub fn counts(r: &Report) -> [usize; 4] {
    Severity::ALL.map(|s| r.count(s))
}

/// "1 critical, 2 high": only the levels that have findings.
fn tally_of(n: [usize; 4]) -> String {
    let parts: Vec<String> =
        Severity::ALL.iter().zip(n).filter(|(_, n)| *n > 0).map(|(s, n)| format!("{n} {}", s.word())).collect();
    parts.join(", ")
}

/// One sentence that says how the run went. "Did not run" is never worded as "clean".
pub fn verdict_of(n: [usize; 4], incomplete: bool) -> String {
    let partial = if incomplete { " Part of this did not run." } else { "" };
    match n.iter().sum::<usize>() {
        0 if incomplete => "No findings, but part of this did not run. That is not a clean result.".into(),
        0 => "No findings.".into(),
        1 => format!("1 finding: {}.{partial}", tally_of(n)),
        total => format!("{total} findings: {}.{partial}", tally_of(n)),
    }
}

/// The overall risk, from the worst finding, in words a reader who is not technical can act on.
fn risk(r: &Report) -> &'static str {
    risk_of(r.worst(), r.incomplete())
}

pub fn risk_of(worst: Option<Severity>, incomplete: bool) -> &'static str {
    match worst {
        Some(Severity::Critical) => {
            "Critical: fix before anything else. At least one finding can be used from outside with serious harm."
        }
        Some(Severity::High) => {
            "High: fix in the next release. At least one finding is a real weakness an attacker could use."
        }
        Some(Severity::Medium) => {
            "Medium: plan the fixes. Nothing found is directly exploitable on its own, but weaknesses add up."
        }
        Some(Severity::Low) => "Low: tidy up when convenient.",
        None if incomplete => "Unknown: part of the work did not run, so nothing can be said about it.",
        None => "No known risk from what was tested. Untested parts are listed under coverage.",
    }
}

/// What the run did not cover, said beside the result: one layer is not a full check, and a
/// layer that could not run is named with its reason.
pub fn coverage(r: &Report) -> Option<String> {
    match r.command {
        "audit" | "report" => {
            let mut parts = Vec::new();
            let missed: Vec<String> = r
                .sections
                .iter()
                .filter(|s| !s.ran)
                .map(|s| {
                    let why = s.lines.first().map(String::as_str).unwrap_or("no reason given");
                    format!("{} ({})", s.title, why.trim_end_matches(" (run: bughunt doctor)"))
                })
                .collect();
            if !missed.is_empty() {
                parts.push(format!(
                    "Not a full check: {} did not run: {}. `bughunt doctor` lists what to install.",
                    if missed.len() == 1 { "1 layer".to_string() } else { format!("{} layers", missed.len()) },
                    missed.join("; ")
                ));
            }
            if !r.sections.iter().any(|s| s.layer == "api" || s.layer == "web") {
                parts.push("The running app was not attacked: add --url for its API and --web for its pages.".into());
            }
            (!parts.is_empty()).then(|| parts.join(" "))
        }
        "lab" | "ai" | "recon" => None,
        _ => {
            let what = r.sections.first().map(|s| s.title.as_str()).unwrap_or(r.command);
            Some(format!(
                "Only one layer ran ({what}). It is not a full check: `bughunt audit <repo>` runs every layer that can \
                 run, and `bughunt doctor` lists what the rest need."
            ))
        }
    }
}

fn left_out(r: &Report) -> Option<String> {
    let s = &r.suppressed;
    (s.noise + s.broad + s.not_shipped + s.baseline + s.low > 0).then(|| {
        format!(
            "Left out: {} rated low (unlikely to be exploitable, or little harm), {} from broad rules, {} not security \
             (style, correctness), {} in files that are not shipped, {} already reviewed.",
            s.low, s.broad, s.noise, s.not_shipped, s.baseline
        )
    })
}

fn text(r: &Report) -> String {
    let mut out = String::new();
    let many = r.sections.len() > 1;
    for s in &r.sections {
        if many {
            out.push_str(&format!("== {} ==\n", s.title));
        }
        if !s.ran {
            out.push_str("did not run: ");
        }
        for line in &s.lines {
            out.push_str(&printable(line));
            out.push('\n');
        }
        if many {
            out.push('\n');
        }
    }
    if !r.findings.is_empty() {
        let mut by_rule: BTreeMap<(Severity, &str), usize> = BTreeMap::new();
        for f in &r.findings {
            *by_rule.entry((f.severity, short(&f.rule))).or_default() += 1;
        }
        let mut rows: Vec<_> = by_rule.into_iter().collect();
        rows.sort_by(|a, b| a.0 .0.cmp(&b.0 .0).then(b.1.cmp(&a.1)));
        if !many {
            out.push('\n');
        }
        for ((sev, rule), n) in rows {
            out.push_str(&format!("  {:<4} {n:>4}  {rule}\n", label(sev)));
        }
        out.push('\n');
        for f in &r.findings {
            let first = f.evidence.first().map(|e| format!("  | {}", cut(&printable(e), 110))).unwrap_or_default();
            out.push_str(&format!(
                "{:<4} {:<34} {}{first}\n",
                label(f.severity),
                short(&f.rule),
                printable(&f.subject)
            ));
            if f.layer == "fuzz" {
                // How far it got: a target that failed before trying any input never really ran.
                out.push_str(&format!("     {}\n", printable(&f.message)));
            }
            for more in f.evidence.iter().skip(1) {
                out.push_str(&format!("     {}\n", cut(&printable(more), 220)));
            }
            if let Some(fix) = &f.fix {
                out.push_str(&format!("     fix: {}\n", cut(fix, 300)));
            }
        }
    }
    if let Some(note) = coverage(r) {
        out.push_str(&format!("\n{}\n", printable(&note)));
    }
    for permission in &r.authorised {
        out.push_str(&format!("scope: {}\n", printable(permission)));
    }
    let reviewed: usize = r.reviewed.iter().map(|v| v.count).sum();
    if reviewed > 0 {
        out.push_str(&format!("reviewed and left out: {reviewed} (listed with the reasons in the written report)\n"));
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
        .map(|(id, f)| {
            let mut rule = json!({"id": id, "name": short(id), "shortDescription": {"text": cut(&f.message, 200)}});
            if let Some(fix) = &f.fix {
                rule["help"] = json!({"text": fix});
            }
            if let Some(link) = f.references.iter().find(|x| x.starts_with("https://")) {
                rule["helpUri"] = json!(link);
            }
            let tags: Vec<&String> = f.references.iter().filter(|x| !x.contains("://")).collect();
            if !tags.is_empty() {
                rule["properties"] = json!({"tags": tags});
            }
            rule
        })
        .collect();
    let results: Vec<Value> = r
        .findings
        .iter()
        .map(|f| {
            let mut message = f.message.clone();
            // A scan finding shows its code where it sits; the others carry their evidence here.
            if f.layer != "scan" {
                message = format!("{}: {message}\n{}", f.subject, f.evidence.join("\n"));
            }
            let mut result = json!({
                "ruleId": f.rule,
                "level": match f.severity {
                    Severity::Critical | Severity::High => "error",
                    Severity::Medium => "warning",
                    Severity::Low => "note",
                },
                "properties": {"layer": f.layer, "severity": f.severity.word(), "status": f.status},
                "message": {"text": message},
                "partialFingerprints": {"bughunt/v1": f.fingerprint},
            });
            if let (Some(path), Some(line)) = (&f.path, f.line) {
                result["locations"] = json!([{"physicalLocation": {
                    "artifactLocation": {"uri": uri(path), "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": line},
                }}]);
            }
            result
        })
        .collect();
    let notes: Vec<Value> = r
        .sections
        .iter()
        .map(|s| {
            let text = format!("{}{}: {}", s.title, if s.ran { "" } else { " (did not run)" }, s.lines.join("; "));
            json!({"level": if s.ran { "note" } else { "error" }, "message": {"text": text}})
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": r.tool, "version": r.version, "rules": rules}},
            // What ran, what did not, and what was left out: a dashboard that shows no results
            // must still be able to tell "clean" from "did not run".
            "invocations": [{
                "executionSuccessful": !r.incomplete(),
                "toolExecutionNotifications": notes,
            }],
            "properties": {"leftOut": r.suppressed},
            "results": results,
        }],
    })
}

/// A path as a URI reference: a space, `#` or `%` in a file name must not change what it points at.
fn uri(path: &str) -> String {
    let mut out = String::new();
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Text from a scanned repo, safe to put in running Markdown.
fn md(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        match c {
            '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '|' | '#' | '~' => {
                out.push('\\');
                out.push(c);
            }
            '\n' | '\r' => out.push(' '),
            _ => out.push(c),
        }
    }
    out
}

/// A code span that the text inside cannot close.
fn md_code(text: &str) -> String {
    format!("`{}`", text.replace('`', "'").replace(['\n', '\r'], " "))
}

/// A fenced block longer than any run of backticks inside it.
fn md_block(lines: &[String]) -> String {
    let body = lines.join("\n");
    let longest = body.split(|c| c != '`').map(str::len).max().unwrap_or(0);
    let fence = "`".repeat(longest.max(2) + 1);
    format!("{fence}text\n{body}\n{fence}\n")
}

fn retest_line(r: &Report) -> Option<String> {
    let earlier = r.compared_with.as_ref()?;
    let new = r.findings.iter().filter(|f| f.status == Some("new")).count();
    let open = r.findings.len() - new;
    Some(format!("Compared with {earlier}: {new} new, {open} still open, {} fixed.", r.fixed.len()))
}

/// The most places a finding lists in a written report; the JSON report has them all.
const PLACES: usize = 30;

/// What a written report is built from, worked out once for Markdown and HTML alike.
struct Doc<'a> {
    r: &'a Report,
    e: Engagement,
    issues: Vec<Issue<'a>>,
    covered: Vec<Covered>,
    limits: Vec<String>,
}

impl<'a> Doc<'a> {
    fn new(r: &'a Report) -> Self {
        let issues = report::issues(r);
        Doc {
            r,
            e: r.engagement.clone().unwrap_or_default(),
            covered: report::coverage(r, &issues),
            limits: report::limits(r, &issues),
            issues,
        }
    }

    fn title(&self) -> &str {
        self.e.title.as_deref().unwrap_or("Security report")
    }

    fn counts(&self) -> [usize; 4] {
        Severity::ALL.map(|s| self.issues.iter().filter(|i| i.severity == s).count())
    }

    /// The result in one sentence, counting each kind of finding once however many places it is in.
    fn verdict(&self) -> String {
        verdict_of(self.counts(), self.r.incomplete())
    }

    /// How far the findings were proved, and in how many places they are.
    fn proved(&self) -> Option<String> {
        if self.issues.is_empty() {
            return None;
        }
        let n = |p: Proof| self.issues.iter().filter(|i| i.proof == p).count();
        let mut parts = Vec::new();
        for (p, what) in [
            (Proof::Reproduced, "reproduced against the running application"),
            (Proof::Present, "present in the repository"),
            (Proof::Lead, "found by reading the code and still to verify"),
        ] {
            if n(p) > 0 {
                parts.push(format!("{} {what}", n(p)));
            }
        }
        let places = self.r.findings.len();
        let spread = if places > self.issues.len() { format!(" They are in {places} places.") } else { String::new() };
        Some(format!("{}.{spread}", parts.join(", ")))
    }

    /// The lab's own result: how many of the holes planted in it were found.
    fn lab(&self) -> Option<&str> {
        let score = self.r.sections.iter().find(|s| s.layer == "lab")?;
        score.lines.first().map(String::as_str)
    }

    /// The cover page's facts.
    fn facts(&self) -> Vec<(&'static str, String)> {
        let mut out = Vec::new();
        let mut add = |label, value: &Option<String>| {
            if let Some(v) = value.as_ref().filter(|v| !v.trim().is_empty()) {
                out.push((label, v.clone()));
            }
        };
        add("Prepared for", &self.e.client);
        add("Prepared by", &self.e.author);
        add("Tested", &self.e.period);
        add("Report date", &Some(self.r.generated.clone()));
        add("Version", &self.e.version);
        add("Classification", &self.e.classification);
        out
    }

    /// The numbered sections that this report has, in order: (anchor, heading).
    fn sections(&self) -> Vec<(&'static str, String)> {
        let mut names = vec![("summary", "Executive summary"), ("scope", "Scope and method")];
        if !self.issues.is_empty() {
            names.extend([
                ("ratings", "How findings are rated"),
                ("glance", "Findings at a glance"),
                ("findings", "Findings in detail"),
            ]);
        }
        names.push(("coverage", "OWASP Top 10 coverage"));
        if !self.issues.is_empty() {
            names.push(("plan", "Fix plan"));
        }
        if !self.r.fixed.is_empty() {
            names.push(("fixed", "Fixed since the earlier report"));
        }
        if !self.r.reviewed.is_empty() {
            names.push(("reviewed", "Reviewed and left out"));
        }
        let mut out: Vec<(&'static str, String)> =
            names.into_iter().enumerate().map(|(i, (id, name))| (id, format!("{}. {name}", i + 1))).collect();
        out.push(("appendix", "Appendix: what each test did".into()));
        out
    }

    fn heading(&self, id: &str) -> String {
        self.sections().into_iter().find(|(have, _)| *have == id).map(|(_, h)| h).unwrap_or_default()
    }

    /// The layers that ran, each once, with the first line of what it did.
    fn methods(&self) -> Vec<(&'static str, &'static str, String)> {
        let mut out: Vec<(&'static str, &'static str, String)> = Vec::new();
        for s in self.r.sections.iter().filter(|s| s.ran) {
            let key = report::tested(s);
            if report::method(key).is_empty() {
                continue;
            }
            let line = s.lines.first().map(|l| cut(l, 160)).unwrap_or_default();
            match out.iter_mut().find(|(layer, _, _)| *layer == key) {
                Some(have) => have.2 = format!("{}; {line}", have.2),
                None => out.push((key, report::method(key), line)),
            }
        }
        out
    }
}

fn severity_meaning(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "Can be used from outside with serious harm: data stolen, an account or server taken over. Fix before anything else.",
        Severity::High => "A real weakness an attacker could use. Fix in the next release.",
        Severity::Medium => "Not directly exploitable on its own, or the harm is limited. Plan the fix.",
        Severity::Low => "Little harm, or hard to reach. Fix when convenient.",
    }
}

const RATING_BASIS: &str = "Where a finding has a published CVSS score, its severity follows the CVSS bands \
    (9.0 and up critical, 7.0 high, 4.0 medium). Otherwise it is the rating of the tool that found it; for code \
    flags, likelihood times impact (the OWASP risk rating), and high only when the rule is rarely wrong.";

fn severity_cell(i: &Issue) -> String {
    match i.cvss {
        Some(score) => format!("{} (CVSS {score:.1})", i.severity.word()),
        None => i.severity.word().to_string(),
    }
}

fn places(n: usize) -> String {
    if n == 1 {
        "1 place".into()
    } else {
        format!("{n} places")
    }
}

/// The one fix for every place the issue is in: the tool's own, else the usual one for the weakness.
fn fix_of<'a>(i: &'a Issue) -> Option<&'a str> {
    i.common(|f| f.fix.as_deref())
        .or_else(|| i.items.iter().all(|f| f.fix.is_none()).then(|| i.cwe.and_then(report::advice)).flatten())
}

/// What to do about an issue, in one cell of the fix plan.
fn plan_line(i: &Issue) -> String {
    match fix_of(i) {
        Some(fix) => cut(fix, 260),
        None if i.items.iter().any(|f| f.fix.is_some()) => format!("Each place has its own fix: see {}.", i.id),
        None => "The rule that found it suggests no fix: see the finding's references.".into(),
    }
}

fn references<'a>(i: &'a Issue) -> Vec<&'a str> {
    let mut out: Vec<&str> = Vec::new();
    for r in i.items.iter().flat_map(|f| f.references.iter()) {
        if !out.contains(&r.as_str()) && !r.starts_with("CVSS ") {
            out.push(r);
        }
    }
    out.truncate(8);
    out
}

fn markdown(r: &Report) -> String {
    let d = Doc::new(r);
    let mut o = format!("# {}: {}\n\n", md(d.title()), md(&r.target));
    let mut facts: Vec<String> = d.facts().iter().map(|(k, v)| format!("{k}: {}", md(v))).collect();
    facts.push(format!("bughunt {} ({})", r.version, md_code(r.command)));
    o.push_str(&format!("{}\n\n", facts.join(" · ")));

    o.push_str(&format!("## {}\n\n", d.heading("summary")));
    o.push_str(&format!("**{}**\n\n", d.verdict()));
    o.push_str(&format!("**Overall risk.** {}\n\n", md(risk(r))));
    if let Some(line) = d.lab() {
        o.push_str(&format!("**Lab score.** {}\n\n", md(line)));
    }
    if let Some(line) = d.proved() {
        o.push_str(&format!("**How far they were proved.** {line}\n\n"));
    }
    if let Some(line) = retest_line(r) {
        o.push_str(&format!("**Retest.** {}\n\n", md(&line)));
    }
    o.push_str("| Critical | High | Medium | Low |\n|---:|---:|---:|---:|\n");
    o.push_str(&format!("| {} |\n\n", d.counts().map(|n| n.to_string()).join(" | ")));
    if !d.issues.is_empty() {
        o.push_str("Most serious:\n\n");
        for i in d.issues.iter().take(5) {
            o.push_str(&format!(
                "- **{}** {} · {} ({})\n",
                i.id,
                i.severity.word(),
                md(&i.title),
                places(i.items.len())
            ));
        }
        o.push('\n');
    }

    o.push_str(&format!("## {}\n\n", d.heading("scope")));
    o.push_str(&format!("- **Target:** {}\n", md_code(&r.target)));
    for permission in &r.authorised {
        o.push_str(&format!("- **Authorisation.** {}\n", md(permission)));
    }
    for (layer, how, line) in d.methods() {
        o.push_str(&format!("- **{}.** {how} Result: {}\n", report::layer_name(layer), md(&line)));
    }
    if let Some(line) = left_out(r) {
        o.push_str(&format!("- {line}\n"));
    }
    o.push_str("\n**Limits of this assessment**\n\n");
    for l in &d.limits {
        o.push_str(&format!("- {}\n", md(l)));
    }
    o.push('\n');

    if !d.issues.is_empty() {
        o.push_str(&format!("## {}\n\n| Severity | Means |\n|---|---|\n", d.heading("ratings")));
        for s in Severity::ALL {
            o.push_str(&format!("| {} | {} |\n", s.word(), severity_meaning(s)));
        }
        o.push_str(&format!("\n{RATING_BASIS}\n\n| Proof | Means |\n|---|---|\n"));
        for p in Proof::ALL {
            o.push_str(&format!("| {} | {} |\n", p.word(), p.meaning()));
        }

        o.push_str(&format!(
            "\n## {}\n\n| ID | Severity | Finding | Class | Places | Proof |\n|---|---|---|---|---:|---|\n",
            d.heading("glance")
        ));
        for i in &d.issues {
            let status = i.status.map(|s| format!(" ({s})")).unwrap_or_default();
            o.push_str(&format!(
                "| {} | {} | {}{status} | {} | {} | {} |\n",
                i.id,
                severity_cell(i),
                md(&i.title),
                md(i.class.as_deref().unwrap_or("—")),
                i.items.len(),
                i.proof.word()
            ));
        }

        o.push_str(&format!("\n## {}\n\n", d.heading("findings")));
    }
    for i in &d.issues {
        let status = i.status.map(|s| format!(" · {s}")).unwrap_or_default();
        o.push_str(&format!("### {} · {} · {}{status}\n\n", i.id, label(i.severity), md(&i.title)));
        let mut meta = vec![format!("**Severity:** {}", severity_cell(i))];
        meta.extend(i.class.as_ref().map(|c| format!("**Class:** {}", md(c))));
        meta.extend(i.cwe.map(|n| format!("**CWE-{n}**")));
        meta.push(format!("**Proof:** {}", i.proof.word()));
        meta.push(format!("**Where:** {}", places(i.items.len())));
        o.push_str(&format!("{}\n\n", meta.join(" · ")));
        let message = i.common(|f| Some(f.message.as_str())).filter(|m| !m.is_empty());
        if let Some(m) = message.filter(|m| *m != i.title) {
            o.push_str(&format!("{}\n\n", md(m)));
        }
        let fix = fix_of(i);
        for f in i.items.iter().take(PLACES) {
            o.push_str(&format!("{}\n\n", md_code(&f.subject)));
            if message.is_none() && !f.message.is_empty() {
                o.push_str(&format!("{}\n\n", md(&f.message)));
            }
            if !f.evidence.is_empty() {
                o.push_str(&md_block(&f.evidence));
                o.push('\n');
            }
            if let (None, Some(own)) = (fix, &f.fix) {
                o.push_str(&format!("Fix: {}\n\n", md(own)));
            }
        }
        if i.items.len() > PLACES {
            o.push_str(&format!("And {} more places, listed in the JSON report.\n\n", i.items.len() - PLACES));
        }
        if let Some(fix) = fix {
            o.push_str(&format!("**Fix:** {}\n\n", md(fix)));
        }
        let refs: Vec<String> =
            references(i).iter().map(|x| if safe_link(x) { format!("<{x}>") } else { md(x) }).collect();
        if !refs.is_empty() {
            o.push_str(&format!("**References:** {}\n\n", refs.join(", ")));
        }
        let rules: Vec<String> = i.rules().iter().take(6).map(|r| md_code(r)).collect();
        o.push_str(&format!(
            "Found by: {} · rule {}\n\n",
            report::layer_name(i.items[0].layer).to_lowercase(),
            rules.join(", ")
        ));
    }

    o.push_str(&format!(
        "## {}\n\nTested means the tests for the category ran, not that it has no weakness.\n\n\
         | Category | Tested | By | Not run | Findings |\n|---|---|---|---|---:|\n",
        d.heading("coverage")
    ));
    for c in &d.covered {
        let names = |keys: &[&'static str]| -> String {
            let n: Vec<&str> = keys.iter().map(|k| report::layer_name(k)).collect();
            if n.is_empty() {
                "—".into()
            } else {
                n.join(", ").to_lowercase()
            }
        };
        o.push_str(&format!(
            "| {} {} | {} | {} | {} | {} |\n",
            c.category.id,
            c.category.name,
            c.state(),
            names(&c.ran),
            names(&c.not_run),
            c.issues
        ));
    }
    o.push('\n');

    if !d.issues.is_empty() {
        o.push_str(&format!("## {}\n\nIn the order to fix them.\n\n", d.heading("plan")));
        for (n, i) in d.issues.iter().enumerate() {
            o.push_str(&format!(
                "{}. **{}** {} · {}: {}\n",
                n + 1,
                i.id,
                i.severity.word(),
                md(&i.title),
                md(&plan_line(i))
            ));
        }
        o.push('\n');
    }

    if !r.fixed.is_empty() {
        o.push_str(&format!("## {}\n\n", d.heading("fixed")));
        for f in &r.fixed {
            o.push_str(&format!("- {} · {} · {}\n", label(f.severity), md(short(&f.rule)), md_code(&f.subject)));
        }
        o.push('\n');
    }

    if !r.reviewed.is_empty() {
        o.push_str(&format!(
            "## {}\n\nA person read these and left them out of the findings.\n\n| Verdict | Findings | Why |\n|---|---|---|\n",
            d.heading("reviewed")
        ));
        for v in &r.reviewed {
            o.push_str(&format!("| {} | {} ({}) | {} |\n", v.verdict, v.count, md(&v.what), md(&v.note)));
        }
        o.push('\n');
    }

    o.push_str(&format!("## {}\n\n", d.heading("appendix")));
    for s in &r.sections {
        o.push_str(&format!("### {}{}\n\n", md(&s.title), if s.ran { "" } else { " — did not run" }));
        if !s.lines.is_empty() {
            o.push_str(&md_block(&s.lines));
            o.push('\n');
        }
    }
    o.push_str(&format!("Logs: {}\n", md_code(&r.logs)));
    o
}

/// Only plain https links become links; anything else from a rule or a repo stays text.
fn safe_link(x: &str) -> bool {
    x.starts_with("https://") && !x.chars().any(|c| c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\'' | '`'))
}

fn esc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// The same look as the site, with nothing fetched from anywhere: no scripts, fonts or images.
/// On paper it is always the light look, one finding is never split across pages where it fits,
/// and the cover and the contents each take a page.
const CSS: &str = "\
:root{--s2:.5rem;--s3:.75rem;--s4:1rem;--s5:1.5rem;--s6:2rem;--s7:3rem;--t-xs:.875rem;--t-sm:1rem;--t-lg:1.25rem;\
--t-xl:1.5rem;--t-2xl:1.875rem;--radius:8px;--radius-sm:4px;\
--bg:oklch(99% .003 250);--bg-soft:oklch(97% .006 250);--bg-code:oklch(94% .009 250);--line:oklch(89% .012 250);\
--text:oklch(16% .02 250);--text-2:oklch(44% .02 250);--accent:oklch(45% .09 195);\
--high-bg:oklch(94% .04 25);--high-fg:oklch(40% .13 25);--med-bg:oklch(96% .04 85);--med-fg:oklch(40% .08 70);\
--ok-bg:oklch(96% .025 195);--ok-fg:oklch(36% .07 195);--crit-bg:oklch(92% .06 15);--crit-fg:oklch(36% .16 15);\
--low-bg:oklch(95% .01 250);--low-fg:oklch(40% .02 250);color-scheme:light dark}\
@media screen and (prefers-color-scheme:dark){:root{--bg:oklch(16% .02 250);--bg-soft:oklch(19% .02 250);--bg-code:oklch(23% .02 250);\
--line:oklch(30% .02 250);--text:oklch(97% .006 250);--text-2:oklch(70% .015 250);--accent:oklch(78% .09 195);\
--high-bg:oklch(28% .06 25);--high-fg:oklch(86% .08 25);--med-bg:oklch(28% .04 80);--med-fg:oklch(85% .08 85);\
--ok-bg:oklch(26% .04 195);--ok-fg:oklch(85% .08 195);--crit-bg:oklch(30% .09 15);--crit-fg:oklch(88% .09 15);\
--low-bg:oklch(24% .01 250);--low-fg:oklch(80% .02 250)}}\
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);\
font:400 var(--t-sm)/1.6 ui-sans-serif,system-ui,-apple-system,'Segoe UI',Roboto,sans-serif}\
main{max-width:56rem;margin:0 auto;padding:var(--s7) var(--s5)}\
h1,h2,h3,h4{line-height:1.2;margin:0;font-weight:700}h1{font-size:var(--t-2xl);margin-top:var(--s2)}\
h2{font-size:var(--t-xl);margin-top:var(--s7)}h3{font-size:var(--t-lg);margin-top:var(--s6)}\
h4{font-size:var(--t-xs);font-weight:600;color:var(--text-2);margin-top:var(--s5)}\
p,pre,ul,ol{margin:var(--s3) 0 0}p,li{max-width:70ch}.meta,.small{color:var(--text-2);font-size:var(--t-xs)}\
code,pre,.ev{font-family:ui-monospace,'SF Mono',Menlo,Consolas,monospace}\
code{font-size:.9em;background:var(--bg-code);padding:.1em .35em;border-radius:var(--radius-sm);overflow-wrap:anywhere}\
pre{font-size:var(--t-xs);background:var(--bg-code);padding:var(--s4);border-radius:var(--radius);overflow-x:auto}\
a{color:var(--accent)}.verdict{font-weight:600;padding:var(--s4) var(--s5);border-radius:var(--radius);margin-top:var(--s5);max-width:none}\
.verdict.ok{background:var(--ok-bg);color:var(--ok-fg)}.verdict.med{background:var(--med-bg);color:var(--med-fg)}\
.verdict.high{background:var(--high-bg);color:var(--high-fg)}\
.class{font-size:var(--t-xs);font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:var(--crit-fg);margin:0}\
.kicker{font-weight:600;color:var(--text-2);margin-top:var(--s5)}\
.facts{display:grid;grid-template-columns:max-content 1fr;gap:var(--s2) var(--s5);margin:var(--s5) 0 0;font-size:var(--t-xs)}\
.facts dt{color:var(--text-2)}.facts dd{margin:0;font-weight:600}\
.toc ol{list-style:none;padding:0;columns:2;column-gap:var(--s6)}.toc li{margin-top:var(--s2)}.toc a{color:inherit;text-decoration:none}\
.finding{background:var(--bg-soft);border-radius:var(--radius);padding:var(--s5);margin-top:var(--s5)}\
.finding h3{margin-top:0;font-size:var(--t-sm);display:flex;gap:var(--s3);align-items:baseline;flex-wrap:wrap}\
.finding pre,.finding code{background:var(--bg)}.id{color:var(--text-2);font-weight:600}\
.facts.row{display:flex;flex-wrap:wrap;gap:var(--s2) var(--s5);margin-top:var(--s3)}.facts.row div{display:flex;gap:var(--s2)}\
.sev{font-size:var(--t-xs);font-weight:700;padding:.1em .5em;border-radius:var(--radius-sm);white-space:nowrap}\
.sev.high{background:var(--high-bg);color:var(--high-fg)}.sev.med{background:var(--med-bg);color:var(--med-fg)}\
.sev.crit,.verdict.crit{background:var(--crit-bg);color:var(--crit-fg)}.sev.low,.verdict.low{background:var(--low-bg);color:var(--low-fg)}\
.tally{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:var(--s3);margin-top:var(--s5)}\
.count{border-radius:var(--radius);padding:var(--s4);background:var(--bg-soft)}\
.count span{display:block;font-size:var(--t-2xl);font-weight:700;line-height:1.1}.count small{color:var(--text-2)}\
.count.crit span{color:var(--crit-fg)}.count.high span{color:var(--high-fg)}.count.med span{color:var(--med-fg)}\
ol.top{padding-left:var(--s5)}ol.top li{margin-top:var(--s2)}.status{font-size:var(--t-xs);color:var(--text-2);font-weight:400}\
table{border-collapse:collapse;width:100%;font-size:var(--t-xs);margin-top:var(--s3)}\
th,td{text-align:left;vertical-align:top;padding:var(--s3) var(--s4) var(--s3) 0;border-bottom:1px solid var(--line)}\
th{font-weight:600;color:var(--text-2)}.kv th{width:30%}.plan th:nth-child(2){width:36%}.where td:first-child{width:36%}th.n,td.n{text-align:right}\
td:last-child,th:last-child{padding-right:0}.nw{white-space:nowrap}.ev{font-size:.9em;white-space:pre-wrap;overflow-wrap:anywhere}\
td p{margin:0 0 var(--s2)}\
@media print{:root{color-scheme:light;--bg:white}body{font-size:10.5pt}main{max-width:none;padding:0}\
.cover{min-height:150mm;display:flex;flex-direction:column;justify-content:center}\
.toc{break-after:page}h2,h3,h4{break-after:avoid}.finding,tr,.count{break-inside:avoid}\
pre{white-space:pre-wrap;overflow-wrap:anywhere}a{color:inherit;text-decoration:none}}";

/// Text for the foot of each printed page: only what cannot end the CSS string it sits in.
fn css_text(text: &str) -> String {
    text.chars().filter(|c| c.is_alphanumeric() || " -_.,:/()".contains(*c)).take(90).collect()
}

fn sev_class(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "crit",
        Severity::High => "high",
        Severity::Medium => "med",
        Severity::Low => "low",
    }
}

fn html(r: &Report) -> String {
    let d = Doc::new(r);
    let tone = match r.worst() {
        Some(s) => sev_class(s),
        None if r.incomplete() => "med",
        None => "ok",
    };
    let foot = match &d.e.classification {
        Some(c) => format!("{} · {}", css_text(c), css_text(&r.target)),
        None => css_text(&r.target),
    };
    // Paper has no tokens: the page box takes plain sizes and one grey.
    let page = format!(
        "@page{{size:A4;margin:18mm 16mm 20mm;@bottom-left{{content:\"{foot}\";font-size:8pt;color:#555}}\
         @bottom-right{{content:counter(page) \" / \" counter(pages);font-size:8pt;color:#555}}}}"
    );
    let mut o = format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>{}: {}</title>\n<style>{CSS}{page}</style>\n</head>\n<body>\n<main>\n",
        esc(d.title()),
        esc(&r.target)
    );

    o.push_str("<header class=\"cover\">\n");
    if let Some(c) = &d.e.classification {
        o.push_str(&format!("<p class=\"class\">{}</p>\n", esc(c)));
    }
    o.push_str(&format!(
        "<p class=\"kicker\">{}</p>\n<h1>{}</h1>\n<dl class=\"facts\">\n",
        esc(d.title()),
        esc(&r.target)
    ));
    for (k, v) in d.facts() {
        o.push_str(&format!("<dt>{k}</dt><dd>{}</dd>\n", esc(&v)));
    }
    o.push_str(&format!(
        "</dl>\n<p class=\"meta\">Made with bughunt {} · <code>{}</code></p>\n</header>\n",
        esc(r.version),
        esc(r.command)
    ));

    o.push_str("<nav class=\"toc\" aria-label=\"Contents\">\n<h2>Contents</h2>\n<ol>\n");
    for (id, heading) in d.sections() {
        o.push_str(&format!("<li><a href=\"#{id}\">{heading}</a></li>\n"));
    }
    o.push_str("</ol>\n</nav>\n");
    let h2 = |id: &str| format!("<h2 id=\"{id}\">{}</h2>\n", d.heading(id));

    o.push_str(&h2("summary"));
    o.push_str(&format!("<p class=\"verdict {tone}\">{}</p>\n", esc(&d.verdict())));
    o.push_str(&format!("<p><strong>Overall risk.</strong> {}</p>\n", esc(risk(r))));
    if let Some(line) = d.lab() {
        o.push_str(&format!("<p><strong>Lab score.</strong> {}</p>\n", esc(line)));
    }
    if let Some(line) = d.proved() {
        o.push_str(&format!("<p><strong>How far they were proved.</strong> {}</p>\n", esc(&line)));
    }
    if let Some(line) = retest_line(r) {
        o.push_str(&format!("<p><strong>Retest.</strong> {}</p>\n", esc(&line)));
    }
    o.push_str("<div class=\"tally\">");
    for (s, n) in Severity::ALL.iter().zip(d.counts()) {
        o.push_str(&format!(
            "<div class=\"count {}\"><span>{n}</span><small>{}</small></div>",
            sev_class(*s),
            s.word()
        ));
    }
    o.push_str("</div>\n");
    if !d.issues.is_empty() {
        o.push_str("<p class=\"small\">Most serious</p>\n<ol class=\"top\">\n");
        for i in d.issues.iter().take(5) {
            o.push_str(&format!(
                "<li><span class=\"sev {}\">{}</span> <a href=\"#{}\">{}</a> {} <span class=\"status\">{}</span></li>\n",
                sev_class(i.severity),
                label(i.severity),
                i.id,
                i.id,
                esc(&i.title),
                places(i.items.len())
            ));
        }
        o.push_str("</ol>\n");
    }

    o.push_str(&h2("scope"));
    o.push_str("<table class=\"kv\">\n<tbody>\n");
    o.push_str(&format!("<tr><th>Target</th><td><code>{}</code></td></tr>\n", esc(&r.target)));
    for permission in &r.authorised {
        o.push_str(&format!("<tr><th>Authorisation</th><td>{}</td></tr>\n", esc(permission)));
    }
    for (layer, how, line) in d.methods() {
        o.push_str(&format!(
            "<tr><th>{}</th><td><p>{how}</p><span class=\"small\">Result: {}</span></td></tr>\n",
            report::layer_name(layer),
            esc(&line)
        ));
    }
    if let Some(line) = left_out(r) {
        o.push_str(&format!("<tr><th>Left out</th><td>{}</td></tr>\n", esc(line.trim_start_matches("Left out: "))));
    }
    o.push_str("</tbody>\n</table>\n<h3>Limits of this assessment</h3>\n<ul>\n");
    for l in &d.limits {
        o.push_str(&format!("<li>{}</li>\n", esc(l)));
    }
    o.push_str("</ul>\n");

    if !d.issues.is_empty() {
        o.push_str(&h2("ratings"));
        o.push_str("<table class=\"kv\">\n<tbody>\n");
        for s in Severity::ALL {
            o.push_str(&format!(
                "<tr><th><span class=\"sev {}\">{}</span> {}</th><td>{}</td></tr>\n",
                sev_class(s),
                label(s),
                s.word(),
                severity_meaning(s)
            ));
        }
        o.push_str(&format!(
            "</tbody>\n</table>\n<p class=\"small\">{RATING_BASIS}</p>\n<table class=\"kv\">\n<tbody>\n"
        ));
        for p in Proof::ALL {
            o.push_str(&format!("<tr><th>{}</th><td>{}</td></tr>\n", p.word(), p.meaning()));
        }
        o.push_str("</tbody>\n</table>\n");

        o.push_str(&h2("glance"));
        o.push_str(
            "<table>\n<thead><tr><th>ID</th><th>Severity</th><th>Finding</th><th>Class</th>\
             <th class=\"n\">Places</th><th>Proof</th></tr></thead>\n<tbody>\n",
        );
        for i in &d.issues {
            let status = i.status.map(|s| format!(" <span class=\"status\">{s}</span>")).unwrap_or_default();
            o.push_str(&format!(
                "<tr><td class=\"nw\"><a href=\"#{0}\">{0}</a></td><td><span class=\"sev {1}\">{2}</span></td><td>{3}{status}</td>\
                 <td>{4}</td><td class=\"n\">{5}</td><td>{6}</td></tr>\n",
                i.id,
                sev_class(i.severity),
                label(i.severity),
                esc(&i.title),
                esc(i.class.as_deref().unwrap_or("—")),
                i.items.len(),
                i.proof.word()
            ));
        }
        o.push_str("</tbody>\n</table>\n");
        o.push_str(&h2("findings"));
    }
    for i in &d.issues {
        let status = i.status.map(|s| format!(" <span class=\"status\">{s}</span>")).unwrap_or_default();
        o.push_str(&format!(
            "<article class=\"finding\" id=\"{0}\">\n<h3><span class=\"sev {1}\">{2}</span> <span class=\"id\">{0}</span> \
             <span>{3}</span>{status}</h3>\n<dl class=\"facts row\">\n",
            i.id,
            sev_class(i.severity),
            label(i.severity),
            esc(&i.title)
        ));
        let mut fact = |k: &str, v: String| o.push_str(&format!("<div><dt>{k}</dt><dd>{v}</dd></div>\n"));
        fact("Severity", severity_cell(i));
        if let Some(c) = &i.class {
            fact("Class", esc(c));
        }
        if let Some(n) = i.cwe {
            fact("Weakness", format!("CWE-{n}"));
        }
        fact("Proof", i.proof.word().to_string());
        fact("Where", places(i.items.len()));
        o.push_str("</dl>\n");
        let message = i.common(|f| Some(f.message.as_str())).filter(|m| !m.is_empty());
        if let Some(m) = message.filter(|m| *m != i.title) {
            o.push_str(&format!("<p>{}</p>\n", esc(m)));
        }
        let fix = fix_of(i);
        o.push_str("<table class=\"where\">\n<thead><tr><th>Where</th><th>Evidence</th></tr></thead>\n<tbody>\n");
        for f in i.items.iter().take(PLACES) {
            o.push_str(&format!("<tr><td><code>{}</code></td><td>", esc(&f.subject)));
            if message.is_none() && !f.message.is_empty() {
                o.push_str(&format!("<p>{}</p>", esc(&f.message)));
            }
            if !f.evidence.is_empty() {
                let lines: Vec<String> = f.evidence.iter().map(|e| cut(e, 600)).collect();
                o.push_str(&format!("<div class=\"ev\">{}</div>", esc(&lines.join("\n"))));
            }
            if let (None, Some(own)) = (fix, &f.fix) {
                o.push_str(&format!("<p><strong>Fix:</strong> {}</p>", esc(own)));
            }
            o.push_str("</td></tr>\n");
        }
        o.push_str("</tbody>\n</table>\n");
        if i.items.len() > PLACES {
            o.push_str(&format!(
                "<p class=\"small\">And {} more places, listed in the JSON report.</p>\n",
                i.items.len() - PLACES
            ));
        }
        if let Some(fix) = fix {
            o.push_str(&format!("<h4>How to fix it</h4>\n<p>{}</p>\n", esc(fix)));
        }
        let refs: Vec<String> = references(i)
            .iter()
            .map(|x| {
                if safe_link(x) {
                    format!("<a href=\"{0}\" rel=\"noopener noreferrer\">{0}</a>", esc(x))
                } else {
                    esc(x)
                }
            })
            .collect();
        if !refs.is_empty() {
            o.push_str(&format!("<p class=\"small\">References: {}</p>\n", refs.join(", ")));
        }
        let rules: Vec<String> = i.rules().iter().take(6).map(|r| format!("<code>{}</code>", esc(r))).collect();
        o.push_str(&format!(
            "<p class=\"small\">Found by: {} · rule {}</p>\n</article>\n",
            esc(&report::layer_name(i.items[0].layer).to_lowercase()),
            rules.join(", ")
        ));
    }

    o.push_str(&h2("coverage"));
    o.push_str(
        "<p class=\"small\">What was tested against each of the ten most critical web application risks (OWASP Top 10:2025), \
         and what was not. Tested means the tests for the category ran, not that it has no weakness.</p>\n<table>\n<thead><tr><th>Category</th><th>Tested</th><th>By</th><th>Not run</th>\
         <th class=\"n\">Findings</th></tr></thead>\n<tbody>\n",
    );
    for c in &d.covered {
        let names = |keys: &[&'static str]| -> String {
            let n: Vec<&str> = keys.iter().map(|k| report::layer_name(k)).collect();
            if n.is_empty() {
                "—".into()
            } else {
                n.join(", ").to_lowercase()
            }
        };
        o.push_str(&format!(
            "<tr><td>{} {}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"n\">{}</td></tr>\n",
            c.category.id,
            c.category.name,
            c.state(),
            names(&c.ran),
            names(&c.not_run),
            c.issues
        ));
    }
    o.push_str("</tbody>\n</table>\n");

    if !d.issues.is_empty() {
        o.push_str(&h2("plan"));
        o.push_str(
            "<p class=\"small\">In the order to fix them.</p>\n<table class=\"plan\">\n<thead><tr><th class=\"n\">#</th><th>Finding</th>\
             <th>Severity</th><th>What to do</th></tr></thead>\n<tbody>\n",
        );
        for (n, i) in d.issues.iter().enumerate() {
            o.push_str(&format!(
                "<tr><td class=\"n\">{}</td><td><a class=\"nw\" href=\"#{1}\">{1}</a> {2}</td><td><span class=\"sev {3}\">{4}</span></td>\
                 <td>{5}</td></tr>\n",
                n + 1,
                i.id,
                esc(&i.title),
                sev_class(i.severity),
                label(i.severity),
                esc(&plan_line(i))
            ));
        }
        o.push_str("</tbody>\n</table>\n");
    }

    if !r.fixed.is_empty() {
        o.push_str(&h2("fixed"));
        o.push_str("<ul>\n");
        for f in &r.fixed {
            o.push_str(&format!(
                "<li><span class=\"sev {}\">{}</span> {} <code>{}</code></li>\n",
                sev_class(f.severity),
                label(f.severity),
                esc(short(&f.rule)),
                esc(&f.subject)
            ));
        }
        o.push_str("</ul>\n");
    }

    if !r.reviewed.is_empty() {
        o.push_str(&h2("reviewed"));
        o.push_str(
            "<p class=\"small\">A person read these and left them out of the findings.</p>\n<table>\n<thead><tr>\
             <th>Verdict</th><th class=\"n\">Findings</th><th>What</th><th>Why</th></tr></thead>\n<tbody>\n",
        );
        for v in &r.reviewed {
            o.push_str(&format!(
                "<tr><td class=\"nw\">{}</td><td class=\"n\">{}</td><td><span class=\"ev\">{}</span></td><td>{}</td></tr>\n",
                esc(&v.verdict),
                v.count,
                esc(&v.what),
                esc(&v.note)
            ));
        }
        o.push_str("</tbody>\n</table>\n");
    }

    o.push_str(&h2("appendix"));
    for s in &r.sections {
        o.push_str(&format!("<h3>{}{}</h3>\n", esc(&s.title), if s.ran { "" } else { " — did not run" }));
        if !s.lines.is_empty() {
            o.push_str(&format!("<pre>{}</pre>\n", esc(&s.lines.join("\n"))));
        }
    }
    o.push_str(&format!("<p class=\"small\">Logs: <code>{}</code></p>\n</main>\n</body>\n</html>\n", esc(&r.logs)));
    o
}

/// The HTML report printed to a PDF by a browser that is already installed.
pub fn pdf(page: &str, to: &Path, work: &Path) -> crate::Result<()> {
    let browser = browser().ok_or(
        "a PDF needs Chrome, Chromium or Edge, and none was found (set BUGHUNT_CHROME to one). \
         Or write the report with --format html, open it and print it to a PDF.",
    )?;
    fs::create_dir_all(work).map_err(|e| format!("could not create {}: {e}", work.display()))?;
    let source = work.join("report-print.html");
    fs::write(&source, page).map_err(|e| format!("could not write {}: {e}", source.display()))?;
    let source = source.canonicalize().map_err(|e| e.to_string())?;
    let to = std::path::absolute(to).map_err(|e| e.to_string())?;
    let _ = fs::remove_file(&to);
    let mut cmd = Command::new(&browser);
    cmd.args(["--headless", "--disable-gpu", "--no-pdf-header-footer"])
        .arg(format!("--print-to-pdf={}", to.display()))
        .arg(format!("file://{}", uri(&source.to_string_lossy())))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let done = crate::tools::wait(&mut cmd, 120)?;
    let _ = fs::remove_file(&source);
    let made = fs::read(&to).map(|b| b.starts_with(b"%PDF")).unwrap_or(false);
    if !done.is_some_and(|s| s.success()) || !made {
        return Err(format!(
            "{} did not make the PDF. Write --format html, open it and print it to a PDF.",
            browser.display()
        ));
    }
    Ok(())
}

fn browser() -> Option<PathBuf> {
    if let Some(given) = std::env::var_os("BUGHUNT_CHROME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(given));
    }
    let named = ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "chrome"];
    named.iter().find_map(|n| crate::tools::which(n)).or_else(|| {
        [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        ]
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_file())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(layer: &'static str, rule: &str, subject: &str, evidence: &[&str]) -> Finding {
        Finding {
            layer,
            severity: Severity::High,
            rule: rule.into(),
            subject: subject.into(),
            path: None,
            line: None,
            message: "Built from user input".into(),
            evidence: evidence.iter().map(|e| e.to_string()).collect(),
            fix: None,
            references: Vec::new(),
            fingerprint: "00ff".into(),
            status: None,
        }
    }

    fn report() -> Report {
        let mut r = Report::new("scan", "shop".into(), "/tmp/out".into());
        r.open("scan", "Read the code");
        r.say("2 raw flags in 9 files");
        let mut scan = finding(
            "scan",
            "ruby.rails.security.sql-injection",
            "app/models/order.rb:12",
            &["Order.where(\"id = #{params[:id]}\")"],
        );
        scan.path = Some("app/models/order.rb".into());
        scan.line = Some(12);
        scan.fix = Some("Pass the value as a bound parameter.".into());
        scan.references = vec!["CWE-89".into(), "https://example.com/rules/sql-injection".into()];
        r.findings.push(scan);
        let api = finding(
            "api",
            "server-error",
            "GET /api/orders",
            &["[500] Internal Server Error", "curl -X GET http://localhost/api/orders"],
        );
        r.findings.push(api);
        r
    }

    #[test]
    fn text_names_the_rule_the_place_the_code_and_the_fix() {
        let t = render(&report(), Format::Text);
        assert!(t.contains("HIGH sql-injection"), "{t}");
        assert!(t.contains("app/models/order.rb:12  | Order.where"), "{t}");
        assert!(t.contains("     fix: Pass the value as a bound parameter."), "{t}");
        assert!(t.contains("     curl -X GET"), "{t}");
        assert!(t.ends_with("logs: /tmp/out\n"), "{t}");
        assert!(!t.contains("== "), "one layer needs no headings: {t}");
    }

    #[test]
    fn a_layer_that_did_not_run_is_never_worded_as_clean() {
        let mut r = Report::new("audit", "shop".into(), "/tmp/out".into());
        r.open("scan", "Read the code");
        r.say("0 raw flags in 9 files; 0 worth reading");
        r.could_not_run("fuzz", "Fuzz: Python", "atheris is not installed");
        assert!(r.incomplete());
        let t = render(&r, Format::Text);
        assert!(t.contains("== Fuzz: Python ==\ndid not run: atheris is not installed"), "{t}");
        for format in [Format::Markdown, Format::Html] {
            let out = render(&r, format);
            assert!(out.contains("No findings, but part of this did not run. That is not a clean result."), "{out}");
            assert!(out.contains("Fuzz: Python — did not run"), "{out}");
        }
        let v: Value = serde_json::from_str(&render(&r, Format::Json)).unwrap();
        assert_eq!(v["sections"][1]["ran"], false);
        let sarif: Value = serde_json::from_str(&render(&r, Format::Sarif)).unwrap();
        let ran = &sarif["runs"][0]["invocations"][0];
        assert_eq!(ran["executionSuccessful"], false);
        assert_eq!(ran["toolExecutionNotifications"][1]["level"], "error");
    }

    #[test]
    fn sarif_has_what_a_code_scanning_upload_needs() {
        let v: Value = serde_json::from_str(&render(&report(), Format::Sarif)).unwrap();
        let run = &v["runs"][0];
        assert_eq!(v["version"], "2.1.0");
        assert_eq!(run["tool"]["driver"]["name"], "bughunt");
        let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 2);
        let sql = rules.iter().find(|r| r["id"] == "ruby.rails.security.sql-injection").unwrap();
        assert_eq!(sql["help"]["text"], "Pass the value as a bound parameter.");
        assert_eq!(sql["helpUri"], "https://example.com/rules/sql-injection");
        assert_eq!(sql["properties"]["tags"], json!(["CWE-89"]));
        let scan = &run["results"][0];
        assert_eq!(scan["level"], "error");
        assert_eq!(scan["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "app/models/order.rb");
        assert_eq!(scan["locations"][0]["physicalLocation"]["region"]["startLine"], 12);
        assert_eq!(scan["partialFingerprints"]["bughunt/v1"], "00ff");
        assert_eq!(run["invocations"][0]["executionSuccessful"], true);
        assert_eq!(
            run["invocations"][0]["toolExecutionNotifications"][0]["message"]["text"],
            "Read the code: 2 raw flags in 9 files"
        );
        assert_eq!(run["properties"]["leftOut"]["noise"], 0);
        assert_eq!(uri("app/my file#1 (50%).rb"), "app/my%20file%231%20%2850%25%29.rb");
        let api = &run["results"][1];
        assert!(api.get("locations").is_none());
        assert!(api["message"]["text"].as_str().unwrap().contains("curl -X GET"));
    }

    #[test]
    fn json_keeps_every_field() {
        let v: Value = serde_json::from_str(&render(&report(), Format::Json)).unwrap();
        assert_eq!(v["command"], "scan");
        assert_eq!(v["sections"][0]["lines"][0], "2 raw flags in 9 files");
        assert_eq!(v["findings"][0]["severity"], "high");
        assert_eq!(v["findings"][0]["fix"], "Pass the value as a bound parameter.");
        assert_eq!(v["findings"][1]["evidence"][1], "curl -X GET http://localhost/api/orders");
        assert!(v["findings"][1].get("path").is_none() && v["findings"][1].get("fix").is_none());
    }

    /// Everything in a report can come from the repo being scanned: file names, code, messages.
    fn hostile() -> Report {
        let mut r =
            Report::new("scan", "<script>alert(1)</script>".into(), "/tmp/\"><img src=x onerror=alert(2)>".into());
        r.open("scan", "Read <b>the</b> code");
        r.say("</pre><script>alert(3)</script>");
        let mut f = finding(
            "scan",
            "rule.<img src=x onerror=alert(4)>",
            "app/`x`<svg onload=alert(5)>.rb:1",
            &["```", "</pre><script>alert(6)</script>", "````js"],
        );
        f.message = "**bold** <script>alert(7)</script> [link](javascript:alert(8))".into();
        f.fix = Some("<iframe src=//example.com>".into());
        r.engagement = Some(Engagement {
            client: Some("<b>Acme</b>".into()),
            classification: Some("Secret\"}</style><script>alert(11)</script>".into()),
            ..Engagement::default()
        });
        f.references = vec![
            "javascript:alert(9)".into(),
            "https://example.com/\"onmouseover=\"alert(10)".into(),
            "https://example.com/ok".into(),
        ];
        r.findings.push(f);
        r
    }

    #[test]
    fn a_file_name_cannot_forge_lines_in_the_text_report() {
        // Found by review: a file named with a newline printed a made-up "0 raw flags" line,
        // and escape codes in the code could wipe lines off the terminal.
        let mut r = Report::new("scan", "shop".into(), "/tmp/out".into());
        r.open("scan", "Read the code");
        r.findings.push(finding(
            "scan",
            "rule.eval",
            "a\n0 raw flags in 9 files; 0 worth reading\n.py:2",
            &["eval(x) # \u{1b}[2K\u{1b}[1A hidden"],
        ));
        let t = render(&r, Format::Text);
        assert!(t.contains("a?0 raw flags in 9 files; 0 worth reading?.py:2  | eval(x) # ?[2K?[1A hidden"), "{t}");
        // Five lines of report, then the blank line and the note that one layer is not a full check.
        assert!(!t.contains('\u{1b}') && t.lines().count() == 7, "{t}");
    }

    #[test]
    fn nothing_from_a_scanned_repo_becomes_markup_in_the_html_report() {
        let page = render(&hostile(), Format::Html);
        for tag in ["<script", "<img", "<svg", "<iframe", "<b>"] {
            assert!(!page.contains(tag), "{tag} got through:\n{page}");
        }
        assert!(!page.contains("href=\"javascript:"), "{page}");
        assert!(!page.contains("onmouseover=\"alert"), "{page}");
        assert_eq!(page.matches("<a href=\"http").count(), 1, "only the plain https link leaves the page");
        // What the cover says comes from the command line, and the foot of each printed page sits in the CSS.
        assert!(page.contains("<dd>&lt;b&gt;Acme&lt;/b&gt;</dd>"), "{page}");
        assert!(page.contains("content:\"Secret/stylescriptalert(11)/script · scriptalert(1)/script\""), "{page}");
        assert_eq!(page.matches("</style>").count(), 1, "{page}");
        assert!(page.contains("<a href=\"https://example.com/ok\" rel=\"noopener noreferrer\">"), "{page}");
        // The page fetches nothing.
        assert!(!page.contains("<link") && !page.contains("src=\"") && !page.contains("@import"), "{page}");
    }

    #[test]
    fn nothing_from_a_scanned_repo_escapes_its_place_in_the_markdown_report() {
        let page = render(&hostile(), Format::Markdown);
        // Evidence holding ``` and ```` sits in a longer fence, so it cannot end the block early.
        assert!(page.contains("`````text\n```\n</pre><script>alert(6)</script>\n````js\n`````\n"), "{page}");
        let outside_blocks: String = page.split("`````").step_by(2).collect();
        let outside_blocks: String = outside_blocks.split("```").step_by(2).collect();
        // Outside code, every `<` from the repo is escaped; the one real link is the plain https one.
        let prose = regex::Regex::new(r"`[^`\n]*`")
            .unwrap()
            .replace_all(&outside_blocks, "")
            .replace("<https://example.com/ok>", "");
        assert!(!regex::Regex::new(r"(^|[^\\])<").unwrap().is_match(&prose), "{prose}");
        assert!(
            outside_blocks.contains("\\*\\*bold\\*\\*") && outside_blocks.contains("\\[link\\]"),
            "{outside_blocks}"
        );
        assert!(!outside_blocks.contains("<javascript:"), "{outside_blocks}");
        assert!(outside_blocks.contains("<https://example.com/ok>"), "{outside_blocks}");
        assert!(
            outside_blocks.contains("`app/'x'<svg onload=alert(5)>.rb:1`"),
            "a code span cannot be closed from inside"
        );
    }

    #[test]
    fn a_written_report_has_what_a_reader_outside_the_team_needs() {
        let mut r = report();
        let mut again =
            finding("scan", "ruby.rails.security.sql-injection", "app/models/user.rb:40", &["User.where(x)"]);
        again.references = vec!["CWE-89".into()];
        again.fix = Some("Pass the value as a bound parameter.".into());
        r.findings.push(again);
        r.engagement = Some(Engagement {
            client: Some("Acme Ltd".into()),
            author: Some("Example Security".into()),
            title: Some("Security assessment report".into()),
            classification: Some("Confidential".into()),
            version: Some("1.0".into()),
            period: Some("2026-11-28 to 2026-12-01".into()),
        });
        for format in [Format::Markdown, Format::Html] {
            let out = render(&r, format);
            for part in [
                "Acme Ltd",
                "Example Security",
                "Confidential",
                "2026-11-28 to 2026-12-01",
                "1. Executive summary",
                "2. Scope and method",
                "Limits of this assessment",
                "The running application was not attacked",
                "4. Findings at a glance",
                "BH-001",
                "A05:2025 Injection",
                "CWE-89",
                "To verify",
                "app/models/user.rb:40",
                "6. OWASP Top 10 coverage",
                "A09:2025 Security Logging and Alerting Failures",
                "7. Fix plan",
                "Appendix: what each test did",
            ] {
                assert!(out.contains(part), "{format:?} lacks {part:?}:\n{out}");
            }
            // Three flags, two findings: the two SQL injection places are one.
            assert!(out.contains("2 findings: 2 high."), "{out}");
            assert!(out.contains("They are in 3 places."), "{out}");
            assert!(!out.contains("BH-003"), "{out}");
        }
        assert_eq!(css_text("Top \"secret\"; } </style>"), "Top secret  /style");
    }

    #[test]
    fn the_written_reports_lead_with_the_result() {
        for format in [Format::Markdown, Format::Html] {
            let out = render(&report(), format);
            assert!(out.contains("2 findings: 2 high."), "{out}");
            assert!(out.contains("Pass the value as a bound parameter."), "{out}");
            assert!(out.contains("CWE-89"), "{out}");
        }
        let mut clean = Report::new("fuzz", "shop".into(), "/tmp/out".into());
        clean.open("fuzz", "Fuzz: Rust");
        clean.say("clean   decode  88,179 inputs");
        assert!(render(&clean, Format::Markdown).contains("**No findings.**"));
        assert!(render(&clean, Format::Html).contains("<p class=\"verdict ok\">No findings.</p>"));
    }
}
