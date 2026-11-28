#![no_main]
//! Builds a well-formed report from parts and checks the count of each outcome against a
//! second, simpler reckoning: every failure is kept, counted as noise, or a repeat. None vanish.
use bughunt::api::{parse_junit, triage};
use libfuzzer_sys::arbitrary::{self, Arbitrary};
use libfuzzer_sys::fuzz_target;
use std::collections::HashSet;

const METHODS: [&str; 5] = ["GET", "POST", "DELETE", "QUERY", "TRACE"];
const STATUS: [(u16, &str); 6] =
    [(500, "Internal Server Error"), (501, "Not Implemented"), (429, "Too Many Requests"), (200, "OK"), (503, "Service Unavailable"), (502, "Bad Gateway")];

#[derive(Arbitrary, Debug)]
struct Part {
    status: u8,
    sent: u8,
    login_check: bool,
}

#[derive(Arbitrary, Debug)]
struct Case {
    method: u8,
    path: u8,
    parts: Vec<Part>,
}

fuzz_target!(|cases: Vec<Case>| {
    let mut xml = String::from("<testsuites><testsuite name=\"s\">");
    let (mut kept, mut made_up, mut limited) = (HashSet::new(), 0, 0);
    let mut names = HashSet::new();
    for case in cases.iter().take(12) {
        let method = METHODS[case.method as usize % 3];
        let name = format!("{method} /api/items/{}", case.path % 4);
        if !names.insert(name.clone()) {
            continue;
        }
        xml.push_str(&format!("<testcase name=\"{name}\"><failure message=\"x\">"));
        for (i, part) in case.parts.iter().take(6).enumerate() {
            let (code, words) = STATUS[part.status as usize % STATUS.len()];
            let sent = METHODS[part.sent as usize % METHODS.len()];
            let (id, title, rule) = if part.login_check {
                ("ST401", "Unexpected response to a request without authentication", "login-not-checked")
            } else {
                ("ST101", "Server error", "server-error")
            };
            xml.push_str(&format!(
                "{}. Test Case ID: c{i}\n\n- {id} {title}\n\n[{code}] {words}:\n\n    `body`\n\nReproduce with:\n\n    curl -X {sent} http://localhost:3000/api/items/1\n\n",
                i + 1
            ));
            if code == 501 && sent != method {
                made_up += 1;
            } else if code == 429 {
                limited += 1;
            } else {
                kept.insert((rule, name.clone(), code));
            }
        }
        xml.push_str("</failure></testcase>");
    }
    xml.push_str("</testsuite></testsuites>");

    let parsed = parse_junit(&xml).expect("a well-formed report");
    assert_eq!(parsed.len(), names.len());
    let t = triage(&parsed);
    assert_eq!((t.not_a_method, t.rate_limited), (made_up, limited), "{xml}");
    let found: HashSet<(String, String)> = t.findings.iter().map(|f| (f.rule.clone(), f.subject.clone())).collect();
    let expected: HashSet<(String, String)> = kept.iter().map(|(rule, name, _)| (rule.to_string(), name.clone())).collect();
    assert_eq!(found, expected, "{xml}");
    assert_eq!(t.findings.len(), kept.len(), "{xml}");
});
