#![no_main]
//! Any text given as a routes listing becomes a description that holds together.
use bughunt::api::routes_to_openapi;
use bughunt::config::pattern;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    let skip = pattern("sign_out|webhook", &[], "api.skip").unwrap();
    let public = pattern("health|public", &[], "api.public").unwrap();
    let r = routes_to_openapi(text, &["GET", "POST"], "/api/", &skip, &public);
    let (doc, ops, open) = (&r.doc, r.ops, r.open);
    let paths = doc["paths"].as_object().expect("paths");
    let mut counted = 0;
    for (path, by_verb) in paths {
        assert!(path.starts_with("/api/") && !path.contains('*') && !path.contains('(') && !path.contains(':'), "{path}");
        assert!(!skip.is_match(path), "{path}");
        for (verb, op) in by_verb.as_object().expect("verbs") {
            counted += 1;
            assert!(verb == "get" || verb == "post", "{verb}");
            let named = op["parameters"].as_array().expect("parameters").len();
            assert_eq!(named, path.matches('{').count(), "{path}");
        }
    }
    assert_eq!(counted, ops);
    assert!(open <= ops);
});
