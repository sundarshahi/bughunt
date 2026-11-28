#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // A promise, not just "did not crash": decoding what was encoded gives the original back.
    assert_eq!(shop::decode(&shop::encode(data)).as_deref(), Some(data));
});
