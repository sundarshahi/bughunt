#![no_main]
//! Everything in a report can come from the repo being scanned, and its cover from the command
//! line. Whatever it is, the HTML page gains no markup from it, and the JSON and SARIF stay valid.
use bughunt::finding::{Engagement, Finding, Report, Reviewed, Severity};
use bughunt::{output, Format};
use libfuzzer_sys::arbitrary::{self, Arbitrary};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input {
    target: String,
    title: String,
    line: String,
    rule: String,
    subject: String,
    message: String,
    evidence: Vec<String>,
    fix: Option<String>,
    references: Vec<String>,
    ran: bool,
    client: Option<String>,
    classification: Option<String>,
}

/// A tag no template of ours contains: if it shows up in the page, repo text became markup.
fn mark(text: &str) -> String {
    format!("<zz {text}>\"'&")
}

fuzz_target!(|i: Input| {
    let mut r = Report::new("audit", mark(&i.target), mark(&i.target));
    if i.ran {
        r.open("scan", &mark(&i.title));
        r.say(mark(&i.line));
    } else {
        r.could_not_run("scan", &mark(&i.title), mark(&i.line));
    }
    r.findings.push(Finding {
        layer: "scan",
        severity: Severity::High,
        rule: mark(&i.rule),
        subject: mark(&i.subject),
        path: Some(mark(&i.subject)),
        line: Some(1),
        message: mark(&i.message),
        evidence: i.evidence.iter().take(4).map(|e| mark(e)).collect(),
        fix: i.fix.as_deref().map(mark),
        references: i.references.iter().take(4).cloned().chain([mark("ref")]).collect(),
        fingerprint: mark("fp"),
        status: None,
    });

    r.engagement = Some(Engagement {
        client: i.client.as_deref().map(mark),
        // What ends a CSS string or the style block, since this is also printed at the foot of each page.
        classification: i.classification.as_deref().map(|c| format!("\"}}</style>{}", mark(c))),
        ..Engagement::default()
    });

    // A scope file and a file of review decisions are written by a person, and printed too.
    r.under(mark(&i.line));
    r.reviewed.push(Reviewed { verdict: mark("v"), note: mark(&i.message), count: 1, what: mark(&i.subject) });

    let page = output::render(&r, Format::Html);
    assert!(!page.contains("<zz"), "repo text became markup:\n{page}");
    assert_eq!(page.matches("</style>").count(), 1, "the cover's text ended the style block:\n{page}");
    for link in page.split("href=\"").skip(1) {
        let address = link.split('"').next().unwrap_or("");
        // A link goes to a place in this page that the report named itself, or to a plain https address.
        let inside = address.strip_prefix('#').is_some_and(|id| id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
        assert!(inside || address.starts_with("https://"), "a link that is not plain https: {link:.80}");
        assert!(!address.contains(['<', '>', ' ', '\'']), "{address}");
    }
    assert_eq!(page.matches("<script").count() + page.matches("<img").count() + page.matches("<iframe").count(), 0);

    serde_json::from_str::<serde_json::Value>(&output::render(&r, Format::Json)).expect("valid JSON");
    let sarif: serde_json::Value = serde_json::from_str(&output::render(&r, Format::Sarif)).expect("valid SARIF");
    assert_eq!(sarif["runs"][0]["results"].as_array().map(Vec::len), Some(1));
    let text = output::render(&r, Format::Text);
    assert!(text.contains("logs: "));
    let _ = output::render(&r, Format::Markdown);
});
