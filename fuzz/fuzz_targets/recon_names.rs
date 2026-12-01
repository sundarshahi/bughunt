#![no_main]
//! A certificate log's answer comes from the internet. Whatever it holds, every name kept is a
//! plain host name under the domain asked about: nothing else may reach the report or a lookup.
use bughunt::recon::names;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|answer: &str| {
    for name in names(answer, "example.com") {
        assert!(name == "example.com" || name.ends_with(".example.com"), "outside the domain: {name:?}");
        assert!(
            name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.'),
            "not a plain name: {name:?}"
        );
        assert!(name.len() <= 253 && !name.contains("..") && !name.starts_with(['.', '-']), "{name:?}");
    }
});
