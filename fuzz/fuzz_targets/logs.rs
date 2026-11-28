#![no_main]
//! A fuzzer's log is read without trusting it. "Clean" is only ever said of a run that
//! finished and counted its inputs.
use bughunt::fuzz::{afl_outcome, exit_outcome, go_outcome, libfuzzer_outcome, php_outcome};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|log: &str| {
    assert!(libfuzzer_outcome(log, false).failed, "an error exit is never clean");
    let o = libfuzzer_outcome(log, true);
    if !o.failed {
        assert!(o.runs.is_some(), "clean without a count");
        assert!(!log.lines().any(|l| l.starts_with("SUMMARY: ")), "clean with a failure summary");
        assert!(o.evidence.is_empty() && o.input.is_none());
    }
    assert!(o.evidence.len() <= 6);

    assert!(go_outcome(log, false).failed && !go_outcome(log, true).failed);
    assert!(exit_outcome(log, false).failed && !exit_outcome(log, true).failed);
    let p = php_outcome(log);
    assert!(p.failed || p.runs.is_some(), "PHP clean without a count");
    let a = afl_outcome(log, log);
    assert!(a.failed || a.runs.is_some(), "AFL clean without a count");
});
