#![no_main]
//! The scanner's output is read without trusting it: never a panic, nothing counted twice,
//! and everything is either shown or counted as left out.
use bughunt::config;
use bughunt::scan::{triage, Filters, Raw, Show};
use libfuzzer_sys::fuzz_target;
use std::collections::HashSet;
use std::path::Path;

fuzz_target!(|json: &str| {
    let Ok(raw) = serde_json::from_str::<Raw>(json) else { return };
    let filters = Filters::new(&config::Scan::default()).unwrap();
    let t = triage(raw, Path::new("/work/shop"), Path::new("/cache/opengrep-rules"), &filters, Show::Shortlist);
    assert!(t.findings.len() + t.noise + t.broad + t.not_shipped + t.low <= t.raw);
    let mut seen = HashSet::new();
    for f in &t.findings {
        assert!(seen.insert((f.rule.clone(), f.path.clone(), f.line)), "shown twice: {f:?}");
        assert_eq!(f.fingerprint.len(), 16);
    }
    assert!(t.findings.windows(2).all(|w| w[0].severity <= w[1].severity), "high findings come first");

    let Ok(again) = serde_json::from_str::<Raw>(json) else { return };
    let all = triage(again, Path::new("/work/shop"), Path::new("/cache/opengrep-rules"), &filters, Show::All);
    assert_eq!((all.noise, all.broad, all.not_shipped, all.low), (0, 0, 0, 0));
    assert_eq!(all.findings.len(), t.findings.len() + t.noise + t.broad + t.not_shipped + t.low, "--all shows exactly what was left out");
});
