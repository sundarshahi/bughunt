#![no_main]
//! A report written by another program, read without trusting it: never a panic, and every
//! finding is whole.
use bughunt::api::{parse_junit, triage};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|xml: &str| {
    let Ok(cases) = parse_junit(xml) else { return };
    let t = triage(&cases);
    for f in &t.findings {
        assert_eq!(f.fingerprint.len(), 16);
        assert!(!f.rule.is_empty() && f.evidence.len() <= 3, "{f:?}");
        assert!(cases.iter().any(|c| c.name == f.subject), "a finding for an operation that was not in the report");
    }
});
