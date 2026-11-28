#![no_main]
//! The host guard is the one thing between `bughunt api` and someone else's server.
//! Whatever bughunt reads as "this machine", a browser-grade reader must read the same way.
use bughunt::api::{host_of, is_local};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    let Some(ours) = host_of(text) else { return };
    if !is_local(&ours) {
        return;
    }
    let parsed = match url::Url::parse(text) {
        Ok(parsed) => parsed,
        Err(e) => panic!("bughunt reads {ours:?} as this machine, but it is not an address at all ({e}): {text:?}"),
    };
    let theirs = parsed.host_str().unwrap_or("").trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
    assert!(is_local(&theirs), "bughunt reads {ours:?}, a browser reads {theirs:?}: {text:?}");
    assert!(parsed.username().is_empty() && parsed.password().is_none(), "a login inside an address bughunt accepts: {text:?}");
});
