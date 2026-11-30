//! The report as text for people, JSON for scripts, SARIF for dashboards, or a written report
//! (Markdown, or one self-contained HTML page).

use crate::finding::{Finding, Report, Severity};
use crate::tools::{cut, printable};
use crate::Format;
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub fn render(report: &Report, format: Format) -> String {
    match format {
        Format::Text => text(report),
        Format::Json => pretty(&json!(report)),
        Format::Sarif => pretty(&sarif(report)),
        Format::Markdown => markdown(report),
        Format::Html => html(report),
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
fn verdict(r: &Report) -> String {
    verdict_of(counts(r), r.incomplete())
}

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
        "audit" => {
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
        "lab" | "ai" => None,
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

/// Findings most serious first; within a level, in the order the layers reported them.
fn ranked(r: &Report) -> Vec<&Finding> {
    let mut all: Vec<&Finding> = r.findings.iter().collect();
    all.sort_by_key(|f| f.severity);
    all
}

fn retest_line(r: &Report) -> Option<String> {
    let earlier = r.compared_with.as_ref()?;
    let new = r.findings.iter().filter(|f| f.status == Some("new")).count();
    let open = r.findings.len() - new;
    Some(format!("Compared with {earlier}: {new} new, {open} still open, {} fixed.", r.fixed.len()))
}

fn markdown(r: &Report) -> String {
    let all = ranked(r);
    let mut o = format!("# Security report: {}\n\n", md(&r.target));
    o.push_str(&format!("{} · bughunt {} · {}\n\n", r.generated, r.version, md_code(r.command)));

    o.push_str("## Summary\n\n");
    o.push_str(&format!("**{}**\n\n", verdict(r)));
    o.push_str(&format!("**Overall risk.** {}\n\n", md(risk(r))));
    if let Some(note) = coverage(r) {
        o.push_str(&format!("**Coverage.** {}\n\n", md(&note)));
    }
    if let Some(line) = retest_line(r) {
        o.push_str(&format!("**Retest.** {}\n\n", md(&line)));
    }
    o.push_str("| Critical | High | Medium | Low |\n|---:|---:|---:|---:|\n");
    let n: Vec<String> = Severity::ALL.iter().map(|&s| r.count(s).to_string()).collect();
    o.push_str(&format!("| {} |\n\n", n.join(" | ")));
    if !all.is_empty() {
        o.push_str("Most serious:\n\n");
        for (i, f) in all.iter().take(5).enumerate() {
            o.push_str(&format!(
                "{}. **{}** {} in {}\n",
                i + 1,
                f.severity.word(),
                md(short(&f.rule)),
                md_code(&f.subject)
            ));
        }
        o.push('\n');
    }

    o.push_str("## Scope and method\n\n");
    o.push_str(&format!("- **Target:** {}\n", md_code(&r.target)));
    for s in &r.sections {
        let state = if s.ran { "ran" } else { "**did not run**" };
        let first = s.lines.first().map(|l| format!(": {}", md(&tools_cut(l)))).unwrap_or_default();
        o.push_str(&format!("- **{}** {state}{first}\n", md(&s.title)));
    }
    if let Some(line) = left_out(r) {
        o.push_str(&format!("- {line}\n"));
    }
    o.push('\n');

    if !all.is_empty() {
        o.push_str("## Findings\n\n");
    }
    for (i, f) in all.iter().enumerate() {
        let status = f.status.map(|s| format!(" · {s}")).unwrap_or_default();
        o.push_str(&format!(
            "### {}. {} · {} · {}{status}\n\n",
            i + 1,
            label(f.severity),
            md(short(&f.rule)),
            md_code(&f.subject)
        ));
        if !f.message.is_empty() {
            o.push_str(&format!("{}\n\n", md(&f.message)));
        }
        if !f.evidence.is_empty() {
            o.push_str(&md_block(&f.evidence));
            o.push('\n');
        }
        if let Some(fix) = &f.fix {
            o.push_str(&format!("**Fix:** {}\n\n", md(fix)));
        }
        if !f.references.is_empty() {
            let refs: Vec<String> =
                f.references.iter().map(|x| if safe_link(x) { format!("<{x}>") } else { md(x) }).collect();
            o.push_str(&format!("**References:** {}\n\n", refs.join(", ")));
        }
        o.push_str(&format!(
            "Layer {} · rule {} · fingerprint {}\n\n",
            md(f.layer),
            md_code(&f.rule),
            md_code(&f.fingerprint)
        ));
    }

    if !r.fixed.is_empty() {
        o.push_str("## Fixed since the earlier report\n\n");
        for f in &r.fixed {
            o.push_str(&format!("- {} · {} · {}\n", label(f.severity), md(short(&f.rule)), md_code(&f.subject)));
        }
        o.push('\n');
    }

    o.push_str("## Coverage\n\n");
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

fn tools_cut(line: &str) -> String {
    cut(line, 160)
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
const CSS: &str = "\
:root{--s2:.5rem;--s3:.75rem;--s4:1rem;--s5:1.5rem;--s6:2rem;--s7:3rem;--t-xs:.875rem;--t-sm:1rem;--t-lg:1.25rem;\
--t-xl:1.5rem;--t-2xl:1.875rem;--radius:8px;--radius-sm:4px;\
--bg:oklch(99% .003 250);--bg-soft:oklch(97% .006 250);--bg-code:oklch(94% .009 250);--line:oklch(89% .012 250);\
--text:oklch(16% .02 250);--text-2:oklch(44% .02 250);--accent:oklch(45% .09 195);\
--high-bg:oklch(94% .04 25);--high-fg:oklch(40% .13 25);--med-bg:oklch(96% .04 85);--med-fg:oklch(40% .08 70);\
--ok-bg:oklch(96% .025 195);--ok-fg:oklch(36% .07 195);--crit-bg:oklch(92% .06 15);--crit-fg:oklch(36% .16 15);\
--low-bg:oklch(95% .01 250);--low-fg:oklch(40% .02 250);color-scheme:light dark}\
@media (prefers-color-scheme:dark){:root{--bg:oklch(16% .02 250);--bg-soft:oklch(19% .02 250);--bg-code:oklch(23% .02 250);\
--line:oklch(30% .02 250);--text:oklch(97% .006 250);--text-2:oklch(70% .015 250);--accent:oklch(78% .09 195);\
--high-bg:oklch(28% .06 25);--high-fg:oklch(86% .08 25);--med-bg:oklch(28% .04 80);--med-fg:oklch(85% .08 85);\
--ok-bg:oklch(26% .04 195);--ok-fg:oklch(85% .08 195);--crit-bg:oklch(30% .09 15);--crit-fg:oklch(88% .09 15);\
--low-bg:oklch(24% .01 250);--low-fg:oklch(80% .02 250)}}\
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);\
font:400 var(--t-sm)/1.6 ui-sans-serif,system-ui,-apple-system,'Segoe UI',Roboto,sans-serif}\
main{max-width:56rem;margin:0 auto;padding:var(--s7) var(--s5)}\
h1,h2,h3{line-height:1.2;margin:0;font-weight:700}h1{font-size:var(--t-2xl)}\
h2{font-size:var(--t-xl);margin-top:var(--s7)}h3{font-size:var(--t-lg);margin-top:var(--s6)}\
p,pre,ul{margin:var(--s3) 0 0}.meta,.small{color:var(--text-2);font-size:var(--t-xs)}\
code,pre{font-family:ui-monospace,'SF Mono',Menlo,Consolas,monospace}\
code{font-size:.9em;background:var(--bg-code);padding:.1em .35em;border-radius:var(--radius-sm)}\
pre{font-size:var(--t-xs);background:var(--bg-code);padding:var(--s4);border-radius:var(--radius);overflow-x:auto}\
a{color:var(--accent)}.verdict{font-weight:600;padding:var(--s4) var(--s5);border-radius:var(--radius);margin-top:var(--s5)}\
.verdict.ok{background:var(--ok-bg);color:var(--ok-fg)}.verdict.med{background:var(--med-bg);color:var(--med-fg)}\
.verdict.high{background:var(--high-bg);color:var(--high-fg)}\
.finding{background:var(--bg-soft);border-radius:var(--radius);padding:var(--s5);margin-top:var(--s5)}\
.finding h3{margin-top:0;font-size:var(--t-sm);display:flex;gap:var(--s3);align-items:baseline;flex-wrap:wrap}\
.finding pre{background:var(--bg)}.sev{font-size:var(--t-xs);font-weight:700;padding:.1em .5em;border-radius:var(--radius-sm)}\
.sev.high{background:var(--high-bg);color:var(--high-fg)}.sev.med{background:var(--med-bg);color:var(--med-fg)}\
.sev.crit,.verdict.crit{background:var(--crit-bg);color:var(--crit-fg)}.sev.low,.verdict.low{background:var(--low-bg);color:var(--low-fg)}\
.tally{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:var(--s3);margin-top:var(--s5)}\
.count{border-radius:var(--radius);padding:var(--s4);background:var(--bg-soft)}\
.count span{display:block;font-size:var(--t-2xl);font-weight:700;line-height:1.1}.count small{color:var(--text-2)}\
.count.crit span{color:var(--crit-fg)}.count.high span{color:var(--high-fg)}.count.med span{color:var(--med-fg)}\
ol.top{padding-left:var(--s5)}ol.top li{margin-top:var(--s2)}.status{font-size:var(--t-xs);color:var(--text-2);font-weight:400}\
table{border-collapse:collapse;width:100%;font-size:var(--t-xs);margin-top:var(--s3)}\
th,td{text-align:left;vertical-align:top;padding:var(--s3) var(--s4) var(--s3) 0;border-bottom:1px solid var(--line)}\
th{font-weight:600;color:var(--text-2);width:30%}";

fn sev_class(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "crit",
        Severity::High => "high",
        Severity::Medium => "med",
        Severity::Low => "low",
    }
}

fn html(r: &Report) -> String {
    let all = ranked(r);
    let tone = match r.worst() {
        Some(s) => sev_class(s),
        None if r.incomplete() => "med",
        None => "ok",
    };
    let mut o = format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>Security report: {}</title>\n<style>{CSS}</style>\n</head>\n<body>\n<main>\n",
        esc(&r.target)
    );
    o.push_str(&format!(
        "<h1>Security report</h1>\n<p class=\"meta\"><code>{}</code> · {} · bughunt {} · {}</p>\n",
        esc(&r.target),
        esc(&r.generated),
        esc(r.version),
        esc(r.command)
    ));

    o.push_str("<h2>Summary</h2>\n");
    o.push_str(&format!("<p class=\"verdict {tone}\">{}</p>\n", esc(&verdict(r))));
    o.push_str(&format!("<p><strong>Overall risk.</strong> {}</p>\n", esc(risk(r))));
    if let Some(note) = coverage(r) {
        o.push_str(&format!("<p><strong>Coverage.</strong> {}</p>\n", esc(&note)));
    }
    if let Some(line) = retest_line(r) {
        o.push_str(&format!("<p><strong>Retest.</strong> {}</p>\n", esc(&line)));
    }
    o.push_str("<div class=\"tally\">");
    for s in Severity::ALL {
        o.push_str(&format!(
            "<div class=\"count {}\"><span>{}</span><small>{}</small></div>",
            sev_class(s),
            r.count(s),
            s.word()
        ));
    }
    o.push_str("</div>\n");
    if !all.is_empty() {
        o.push_str("<p class=\"small\">Most serious</p>\n<ol class=\"top\">\n");
        for f in all.iter().take(5) {
            o.push_str(&format!(
                "<li><span class=\"sev {}\">{}</span> {} <code>{}</code></li>\n",
                sev_class(f.severity),
                label(f.severity),
                esc(short(&f.rule)),
                esc(&f.subject)
            ));
        }
        o.push_str("</ol>\n");
    }

    o.push_str("<h2>Scope and method</h2>\n<table>\n<tbody>\n");
    o.push_str(&format!("<tr><th>Target</th><td><code>{}</code></td></tr>\n", esc(&r.target)));
    for s in &r.sections {
        let state = if s.ran { "ran".to_string() } else { "<strong>did not run</strong>".to_string() };
        let first = s.lines.first().map(|l| format!(": {}", esc(&tools_cut(l)))).unwrap_or_default();
        o.push_str(&format!("<tr><th>{}</th><td>{state}{first}</td></tr>\n", esc(&s.title)));
    }
    if let Some(line) = left_out(r) {
        o.push_str(&format!("<tr><th>Left out</th><td>{}</td></tr>\n", esc(&line)));
    }
    o.push_str("</tbody>\n</table>\n");

    if !all.is_empty() {
        o.push_str("<h2>Findings</h2>\n");
    }
    for f in &all {
        let status = f.status.map(|s| format!(" <span class=\"status\">{s}</span>")).unwrap_or_default();
        o.push_str(&format!(
            "<article class=\"finding\">\n<h3><span class=\"sev {}\">{}</span> <span>{}</span> <code>{}</code>{status}</h3>\n",
            sev_class(f.severity),
            label(f.severity),
            esc(short(&f.rule)),
            esc(&f.subject)
        ));
        if !f.message.is_empty() {
            o.push_str(&format!("<p>{}</p>\n", esc(&f.message)));
        }
        if !f.evidence.is_empty() {
            o.push_str(&format!("<pre>{}</pre>\n", esc(&f.evidence.join("\n"))));
        }
        if let Some(fix) = &f.fix {
            o.push_str(&format!("<p><strong>Fix:</strong> {}</p>\n", esc(fix)));
        }
        if !f.references.is_empty() {
            let refs: Vec<String> = f
                .references
                .iter()
                .map(|x| {
                    if safe_link(x) {
                        format!("<a href=\"{0}\" rel=\"noopener noreferrer\">{0}</a>", esc(x))
                    } else {
                        esc(x)
                    }
                })
                .collect();
            o.push_str(&format!("<p class=\"small\">References: {}</p>\n", refs.join(", ")));
        }
        o.push_str(&format!(
            "<p class=\"small\">Layer {} · rule <code>{}</code> · fingerprint <code>{}</code></p>\n</article>\n",
            esc(f.layer),
            esc(&f.rule),
            esc(&f.fingerprint)
        ));
    }

    if !r.fixed.is_empty() {
        o.push_str("<h2>Fixed since the earlier report</h2>\n<ul>\n");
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

    o.push_str("<h2>Coverage</h2>\n");
    for s in &r.sections {
        o.push_str(&format!("<h3>{}{}</h3>\n", esc(&s.title), if s.ran { "" } else { " — did not run" }));
        if !s.lines.is_empty() {
            o.push_str(&format!("<pre>{}</pre>\n", esc(&s.lines.join("\n"))));
        }
    }
    o.push_str(&format!("<p class=\"small\">Logs: <code>{}</code></p>\n</main>\n</body>\n</html>\n", esc(&r.logs)));
    o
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
        assert_eq!(page.matches("<a href=").count(), 1, "only the plain https link is a link");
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
