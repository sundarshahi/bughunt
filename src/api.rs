//! Layer 1: attack a running API with Schemathesis. Server errors and missing login checks.

use crate::config::{self, pattern};
use crate::finding::{Finding, Report, Severity};
use crate::tools::{self, thousands};
use crate::{Ctx, Result};
use quick_xml::events::Event;
use quick_xml::Reader;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

/// Reads that still change something, leave the app, or need a third party: never called.
const SKIP: &str = "sign_out|logout|unsubscribe|track|pixel|click|callback|oauth|omniauth|confirm|accept|decline\
|redirect|webhook|export|download|impersonat|letter_opener|good_job|rails/|cable|sso|saml|magic\
|verify|reset|unlock";
/// Controllers that answer without a login on purpose.
const PUBLIC: &str = "public|ingest|auth|sessions|registrations|passwords|health|loader|referral|booking|forms?/submit";
const TOKEN_ENV: &str = "BUGHUNT_TOKEN";

#[derive(clap::Args)]
pub struct Args {
    /// Base address of the running app, e.g. http://localhost:3000
    #[arg(long)]
    pub url: String,
    /// OpenAPI file that describes the API
    #[arg(long, value_name = "FILE", conflicts_with = "rails_routes", required_unless_present = "rails_routes")]
    pub spec: Option<PathBuf>,
    /// Output of `bin/rails routes`, turned into a minimal description
    #[arg(long, value_name = "FILE")]
    pub rails_routes: Option<PathBuf>,
    /// File holding a test user's login token (or set BUGHUNT_TOKEN)
    #[arg(long, value_name = "FILE")]
    pub token_file: Option<PathBuf>,
    /// Generated requests per operation
    #[arg(long, default_value_t = 8)]
    pub examples: u32,
    /// Also send POST, PUT, PATCH and DELETE: only against a throwaway database
    #[arg(long)]
    pub write: bool,
    /// Allow one host that is not this machine: a test environment you own, never production
    #[arg(long, value_name = "HOST")]
    pub allow_host: Option<String>,
    /// Passed to Schemathesis as they are, e.g. `-- --rate-limit 400/m`
    #[arg(last = true)]
    pub extra: Vec<String>,
}

pub fn run(a: &Args, ctx: &Ctx) -> Result<Report> {
    let host = host_of(&a.url).ok_or_else(|| format!("{:?} is not an http or https address", a.url))?;
    if !is_local(&host) && a.allow_host.as_deref().map(str::to_ascii_lowercase) != Some(host.clone()) {
        return Err(format!(
            "refusing {host}: this sends thousands of malformed requests. Pass --allow-host {host} only for a test \
             environment you own, never production."
        ));
    }
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    let cfg = config::load(ctx.config.as_deref(), &cwd)?.api;
    let skip = pattern(SKIP, &cfg.skip, "api.skip")?;
    let public = pattern(PUBLIC, &cfg.public, "api.public")?;
    let token = match &a.token_file {
        Some(f) => fs::read_to_string(f).map_err(|e| format!("could not read {}: {e}", f.display()))?,
        None => std::env::var(TOKEN_ENV).unwrap_or_default(),
    };
    let token = token.trim();
    tools::need("uvx")?;

    let out = ctx.out_dir.join(format!("api-{}", host.replace(':', "_")));
    fs::create_dir_all(&out).map_err(|e| format!("could not create {}: {e}", out.display()))?;
    let mut report = Report::new("api", a.url.clone(), out.display().to_string());

    let spec = match (&a.spec, &a.rails_routes) {
        (Some(spec), _) => {
            if !spec.is_file() {
                return Err(format!("{} is not a file", spec.display()));
            }
            spec.clone()
        }
        (None, Some(routes)) => {
            let text = fs::read_to_string(routes).map_err(|e| format!("could not read {}: {e}", routes.display()))?;
            let methods: &[&str] = if a.write { &["GET", "POST", "PUT", "PATCH", "DELETE"] } else { &["GET"] };
            let prefix = cfg.path_prefix.as_deref().unwrap_or("/api/");
            let (doc, ops, open) = routes_to_openapi(&text, methods, prefix, &skip, &public);
            if ops == 0 {
                return Err(format!("no routes under {prefix} in {}", routes.display()));
            }
            report.summary.push(format!("{ops} operations read from the routes, {open} marked as needing no login"));
            let path = out.join("openapi.json");
            fs::write(&path, format!("{doc:#}\n")).map_err(|e| format!("could not write {}: {e}", path.display()))?;
            path
        }
        (None, None) => return Err("give --spec or --rails-routes".into()),
    };

    let junit = out.join("junit.xml");
    let log = out.join("run.log");
    let _ = fs::remove_file(&junit);
    let mut cmd = Command::new("uvx");
    cmd.args(["--quiet", "schemathesis"]);
    if !token.is_empty() {
        // The token reaches Schemathesis through the environment, never on a command line,
        // where every other process on the machine could read it.
        let settings = out.join("schemathesis.toml");
        fs::write(&settings, format!("headers = {{ Authorization = \"Bearer ${{{TOKEN_ENV}}}\" }}\n"))
            .map_err(|e| format!("could not write {}: {e}", settings.display()))?;
        cmd.arg("--config-file").arg(&settings).env(TOKEN_ENV, token);
    }
    cmd.arg("run").arg(&spec).args(["--url", &a.url]);
    cmd.args(["--checks", "not_a_server_error,ignored_auth", "--phases", "coverage,fuzzing"]);
    cmd.args(["--max-examples", &a.examples.to_string(), "--workers", "2", "--request-timeout", "30"]);
    cmd.args(["--continue-on-failure", "--seed", "1", "--report-junit-path"]).arg(&junit);
    if !a.write {
        cmd.args(["--include-method", "GET"]);
    }
    cmd.args(&a.extra);
    tools::run_logged(&mut cmd, &log)?;

    let xml = fs::read_to_string(&junit).map_err(|_| format!("the run did not finish; see {}", log.display()))?;
    let cases = parse_junit(&xml).map_err(|e| format!("{}: {e}", junit.display()))?;
    let t = triage(&cases);
    report.summary.extend(coverage(&tools::read_lossy(&log), cases.len() as u64));
    if t.not_a_method > 0 {
        report.summary.push(format!(
            "{} answers of 501 to an HTTP method that does not exist were dropped: refusing it is correct",
            t.not_a_method
        ));
    }
    if t.rate_limited > 0 {
        report.summary.push(format!(
            "{} checks were answered 429 (rate limited) and prove nothing: rerun with -- --rate-limit 400/m",
            t.rate_limited
        ));
    }
    report.findings = t.findings;
    Ok(report)
}

/// The host a request to this address would really reach.
pub fn host_of(url: &str) -> Option<String> {
    // A backslash or a space is read differently by different clients: refuse, never guess.
    if url.chars().any(|c| c == '\\' || c.is_whitespace() || c.is_control()) {
        return None;
    }
    let (scheme, rest) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    // `http://localhost:80@example.com/` goes to example.com: the host follows the last `@`.
    let hostport = authority.rsplit('@').next()?;
    let host = match hostport.strip_prefix('[') {
        Some(v6) => v6.split(']').next()?,
        None => hostport.split(':').next()?,
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

pub fn is_local(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1") || host.ends_with(".localhost") || host.ends_with(".test")
}

/// `bin/rails routes` text as a minimal OpenAPI document, with how many operations and how many public.
///
/// ponytail: paths, path parameters and "needs a login or not" only. No request or response shapes,
/// so body fuzzing is blind; pass a real `--spec` when write-method fuzzing matters.
pub fn routes_to_openapi(
    routes: &str,
    methods: &[&str],
    prefix: &str,
    skip: &Regex,
    public: &Regex,
) -> (Value, usize, usize) {
    let line = Regex::new(r"\b(GET|POST|PUT|PATCH|DELETE)(?:\|[A-Z|]+)?\s+(/\S*)\s+(\S+)#(\S+)").unwrap();
    let param = Regex::new(r":(\w+)").unwrap();
    let mut paths: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    let (mut ops, mut open) = (0, 0);
    for m in routes.lines().filter_map(|l| line.captures(l)) {
        let (verb, controller, action) = (&m[1], &m[3], &m[4]);
        let uri = m[2].replace("(.:format)", "");
        let target = format!("{controller}#{action}");
        if !methods.contains(&verb) || !uri.starts_with(prefix) || skip.is_match(&uri) || skip.is_match(&target) {
            continue;
        }
        if uri.contains('*') || uri.contains('(') {
            continue;
        }
        let parameters: Vec<Value> = param
            .captures_iter(&uri)
            .map(|p| json!({"name": &p[1], "in": "path", "required": true, "schema": {"type": "string"}}))
            .collect();
        let mut op = json!({
            "operationId": format!("{target}:{verb}").replace('/', "."),
            "parameters": parameters,
            "responses": {"default": {"description": "any"}},
        });
        let is_public = public.is_match(controller);
        if !is_public {
            op["security"] = json!([{"bearer": []}]);
        }
        let by_verb = paths.entry(param.replace_all(&uri, "{$1}").into_owned()).or_default();
        if !by_verb.contains_key(&verb.to_lowercase()) {
            by_verb.insert(verb.to_lowercase(), op);
            ops += 1;
            open += usize::from(is_public);
        }
    }
    let doc = json!({
        "openapi": "3.0.3",
        "info": {"title": "route-derived", "version": "0"},
        "paths": paths,
        "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
    });
    (doc, ops, open)
}

pub struct Case {
    pub name: String,
    pub failures: Vec<String>,
}

pub fn parse_junit(xml: &str) -> Result<Vec<Case>> {
    let mut reader = Reader::from_str(xml);
    let mut cases: Vec<Case> = Vec::new();
    let mut in_failure = false;
    loop {
        match reader.read_event().map_err(|e| e.to_string())? {
            Event::Start(e) | Event::Empty(e) if e.name().as_ref() == b"testcase" => {
                let mut name = String::new();
                for attr in e.attributes().flatten() {
                    if attr.key.as_ref() == b"name" {
                        name = attr.unescape_value().map_err(|e| e.to_string())?.into_owned();
                    }
                }
                cases.push(Case { name, failures: Vec::new() });
            }
            Event::Start(e) if matches!(e.name().as_ref(), b"failure" | b"error") => {
                in_failure = true;
                if let Some(case) = cases.last_mut() {
                    case.failures.push(String::new());
                }
            }
            Event::End(e) if matches!(e.name().as_ref(), b"failure" | b"error") => in_failure = false,
            Event::Text(t) if in_failure => {
                let text = t.unescape().map_err(|e| e.to_string())?;
                if let Some(failure) = cases.last_mut().and_then(|c| c.failures.last_mut()) {
                    failure.push_str(&text);
                }
            }
            Event::CData(t) if in_failure => {
                if let Some(failure) = cases.last_mut().and_then(|c| c.failures.last_mut()) {
                    failure.push_str(&String::from_utf8_lossy(&t));
                }
            }
            Event::Eof => return Ok(cases),
            _ => {}
        }
    }
}

#[derive(Default)]
pub struct Triage {
    pub findings: Vec<Finding>,
    pub not_a_method: usize,
    pub rate_limited: usize,
}

/// One test case can hold several numbered failures; each is judged on its own.
pub fn triage(cases: &[Case]) -> Triage {
    let numbered = Regex::new(r"(?m)^\d+\. Test Case ID").unwrap();
    let title = Regex::new(r"(?m)^- (ST\d+) ([^\n]+)").unwrap();
    let status = Regex::new(r"\[(\d{3})\] [^\n:]+").unwrap();
    let why = Regex::new(r##""exception":\s*"#(?:\\u003c|<)([^"\\>]+)|(Expected [^\n]+)"##).unwrap();
    let curl = Regex::new(r"curl [^\n]+").unwrap();
    let method = Regex::new(r"curl -X (\w+)").unwrap();
    let mut t = Triage::default();
    let mut seen = HashSet::new();
    for case in cases {
        for failure in &case.failures {
            let mut starts: Vec<usize> = numbered.find_iter(failure).map(|m| m.start()).collect();
            if starts.first() != Some(&0) {
                starts.insert(0, 0);
            }
            starts.push(failure.len());
            for part in starts.windows(2).map(|w| &failure[w[0]..w[1]]).filter(|p| !p.trim().is_empty()) {
                let code = status.captures(part).map(|c| c[1].to_string()).unwrap_or_default();
                // The fuzzer also probes methods the operation does not have (QUERY, TRACE).
                // A 501 to one of those is the server being right.
                let sent = method.captures(part).map(|c| c[1].to_string());
                if code == "501" && sent.as_deref() != case.name.split(' ').next() {
                    t.not_a_method += 1;
                    continue;
                }
                if code == "429" {
                    t.rate_limited += 1;
                    continue;
                }
                let (id, name) = match title.captures(part) {
                    Some(c) => (c[1].to_string(), c[2].trim().to_string()),
                    None => (String::new(), "failure".to_string()),
                };
                let rule = match id.as_str() {
                    "ST101" => "server-error".to_string(),
                    "ST401" => "login-not-checked".to_string(),
                    _ => slug(&name),
                };
                if !seen.insert((rule.clone(), case.name.clone(), code.clone())) {
                    continue;
                }
                let mut evidence: Vec<String> = Vec::new();
                evidence.extend(status.find(part).map(|m| m.as_str().to_string()));
                evidence.extend(why.captures(part).and_then(|c| c.get(1).or(c.get(2))).map(|m| m.as_str().to_string()));
                evidence.extend(curl.find(part).map(|m| m.as_str().to_string()));
                t.findings.push(Finding {
                    layer: "api",
                    severity: if matches!(id.as_str(), "ST101" | "ST401") { Severity::High } else { Severity::Medium },
                    fingerprint: tools::fingerprint(&[&rule, &case.name, &code]),
                    rule,
                    subject: case.name.clone(),
                    path: None,
                    line: None,
                    message: format!("{id} {name}").trim().to_string(),
                    evidence,
                });
            }
        }
    }
    t
}

fn slug(text: &str) -> String {
    let s: String =
        text.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect();
    s.split('-').filter(|p| !p.is_empty()).collect::<Vec<_>>().join("-")
}

/// How much of the API the run really reached. "No failures" on operations that only ever said
/// "not found" is not a clean result, so the report says so.
pub fn coverage(log: &str, operations: u64) -> Vec<String> {
    let count =
        |pattern: &str| -> Option<u64> { Regex::new(pattern).ok()?.captures(log)?.get(1)?.as_str().parse().ok() };
    let mut lines = Vec::new();
    let requests = count(r"(\d+) generated");
    lines.push(match requests {
        Some(n) => format!("{} operations tested with {} requests", thousands(operations), thousands(n)),
        None => format!("{} operations tested", thousands(operations)),
    });
    let not_found = count(r"Missing test data: (\d+) operations").unwrap_or(0);
    let refused = count(r"Authentication failed: (\d+) operations").unwrap_or(0);
    let rejected = count(r"Schema validation mismatch: (\d+) operations").unwrap_or(0);
    if not_found > 0 {
        lines.push(format!(
            "  {} only ever answered \"not found\": no matching records in this database, so barely tested",
            thousands(not_found)
        ));
    }
    if refused > 0 {
        lines.push(format!("  {} only answered \"not allowed\": this login cannot reach them", thousands(refused)));
    }
    if rejected > 0 {
        lines.push(format!("  {} mostly rejected the generated input before running any logic", thousands(rejected)));
    }
    if not_found + refused > 0 {
        lines.push(format!(
            "  at most {} were really exercised",
            thousands(operations.saturating_sub(not_found + refused))
        ));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_this_machine_is_attacked_without_being_told_otherwise() {
        for local in [
            "http://localhost:3000",
            "http://127.0.0.1/api",
            "https://shop.test/x",
            "http://app.localhost:80",
            "http://[::1]:3000/",
        ] {
            assert!(host_of(local).is_some_and(|h| is_local(&h)), "{local}");
        }
        let elsewhere = [
            ("https://example.com", "example.com"),
            ("http://localhost:80@example.com/", "example.com"),
            ("http://localhost@example.com", "example.com"),
            ("http://example.com/#@localhost", "example.com"),
            ("http://example.com?x=@localhost", "example.com"),
            ("http://localhost.example.com", "localhost.example.com"),
            ("http://127.0.0.1.nip.io:3000", "127.0.0.1.nip.io"),
            ("HTTP://LOCALHOST.EXAMPLE.COM", "localhost.example.com"),
        ];
        for (url, host) in elsewhere {
            assert_eq!(host_of(url).as_deref(), Some(host), "{url}");
            assert!(!is_local(host), "{url}");
        }
        for unreadable in
            ["localhost:3000", "ftp://localhost", "http://localhost\\@example.com", "http://local host", "http://"]
        {
            assert_eq!(host_of(unreadable), None, "{unreadable}");
        }
    }

    const ROUTES: &str = "\
                 Prefix Verb   URI Pattern                              Controller#Action
          api_v1_orders GET    /api/v1/orders(.:format)                  api/v1/orders#index
                       POST   /api/v1/orders(.:format)                  api/v1/orders#create
           api_v1_order GET    /api/v1/orders/:id(.:format)              api/v1/orders#show
                       PATCH  /api/v1/orders/:id(.:format)              api/v1/orders#update
                       PUT    /api/v1/orders/:id(.:format)              api/v1/orders#update
     api_v1_order_notes GET    /api/v1/orders/:order_id/notes/:id(.:format) api/v1/notes#show
         api_v1_health GET    /api/v1/health(.:format)                 api/v1/health#show
         api_v1_export GET    /api/v1/orders/export(.:format)           api/v1/orders#export
        api_v1_signout GET    /api/v1/session/end(.:format)            api/v1/sessions#sign_out
                  root GET    /                                         pages#home
                 files GET    /api/v1/files/*path(.:format)            api/v1/files#show";

    fn convert(methods: &[&str]) -> (Value, usize, usize) {
        let none: [String; 0] = [];
        let skip = pattern(SKIP, &none, "api.skip").unwrap();
        let public = pattern(PUBLIC, &none, "api.public").unwrap();
        routes_to_openapi(ROUTES, methods, "/api/", &skip, &public)
    }

    #[test]
    fn routes_become_reads_with_their_path_parameters_and_login_rule() {
        let (doc, ops, open) = convert(&["GET"]);
        let paths = doc["paths"].as_object().unwrap();
        let names: Vec<_> = paths.keys().map(String::as_str).collect();
        assert_eq!(
            names,
            ["/api/v1/health", "/api/v1/orders", "/api/v1/orders/{id}", "/api/v1/orders/{order_id}/notes/{id}"]
        );
        assert_eq!((ops, open), (4, 1));
        let note = &paths["/api/v1/orders/{order_id}/notes/{id}"]["get"];
        let params: Vec<_> =
            note["parameters"].as_array().unwrap().iter().map(|p| p["name"].as_str().unwrap()).collect();
        assert_eq!(params, ["order_id", "id"]);
        assert_eq!(note["security"][0]["bearer"], json!([]));
        assert!(paths["/api/v1/health"]["get"].get("security").is_none());
        assert!(paths["/api/v1/orders"].get("post").is_none());
    }

    #[test]
    fn writes_are_described_only_when_asked_for() {
        let (doc, ops, _) = convert(&["GET", "POST", "PUT", "PATCH", "DELETE"]);
        assert_eq!(ops, 7);
        let order = doc["paths"]["/api/v1/orders/{id}"].as_object().unwrap();
        assert_eq!(order.keys().map(String::as_str).collect::<Vec<_>>(), ["get", "patch", "put"]);
    }

    const JUNIT: &str = r##"<?xml version="1.0" encoding="utf-8"?>
<testsuites errors="0" failures="2" tests="3"><testsuite name="schemathesis">
<testcase name="GET /api/v1/orders/summary" time="3.7"><failure type="failure" message="ST101">1. Test Case ID: NZIdVf

- ST101 Server error

[500] Internal Server Error:

    `{"status":500,"exception":"#\u003cNoMethodError: undefined method total for nil\u003e"}`

Reproduce with:

    curl -X GET -H 'Authorization: [Filtered]' http://127.0.0.1:3000/api/v1/orders/summary

2. Test Case ID: vIHTsw

- ST101 Server error

[501] Not Implemented:

    `Puma caught this error: QUERY method is not supported (Puma::HttpParserError501)`

Reproduce with:

    curl -X QUERY http://127.0.0.1:3000/api/v1/orders/summary
</failure></testcase>
<testcase name="GET /api/v1/invoices" time="1.7"><failure type="failure" message="ST401">1. Test Case ID: SofRDt

- ST401 Unexpected response to a request without authentication

    Expected 401 or 403, got `429 Too Many Requests` for `GET /api/v1/invoices`

[429] Too Many Requests:

    `{"errors":[{"status":"429"}]}`

Reproduce with:

    curl -X GET http://127.0.0.1:3000/api/v1/invoices
</failure></testcase>
<testcase name="GET /api/v1/reports" time="0.2"><failure type="failure" message="ST401">1. Test Case ID: Ab12Cd

- ST401 Unexpected response to a request without authentication

    Expected 401 or 403, got `200 OK` for `GET /api/v1/reports`

[200] OK:

    `{"data":[]}`

Reproduce with:

    curl -X GET http://127.0.0.1:3000/api/v1/reports
</failure></testcase>
<testcase name="GET /api/v1/health" time="0.1"><failure type="failure" message="ST101">1. Test Case ID: Tr4c3x

- ST101 Server error

[501] Not Implemented:

    `Unsupported method ('TRACE')`

Reproduce with:

    curl -X TRACE http://127.0.0.1:3000/api/v1/health

2. Test Case ID: R34l01

- ST101 Server error

[501] Not Implemented:

    `export is not built yet`

Reproduce with:

    curl -X GET http://127.0.0.1:3000/api/v1/health
</failure></testcase>
</testsuite></testsuites>"##;

    #[test]
    fn a_real_crash_and_a_missing_login_check_are_kept_and_the_noise_is_counted() {
        let cases = parse_junit(JUNIT).unwrap();
        assert_eq!(cases.len(), 4);
        let t = triage(&cases);
        assert_eq!((t.not_a_method, t.rate_limited), (2, 1));
        let got: Vec<_> = t.findings.iter().map(|f| (f.rule.as_str(), f.subject.as_str())).collect();
        assert_eq!(
            got,
            [
                ("server-error", "GET /api/v1/orders/summary"),
                ("login-not-checked", "GET /api/v1/reports"),
                // A 501 to the operation's own method is not noise.
                ("server-error", "GET /api/v1/health")
            ]
        );
        let crash = &t.findings[0];
        assert_eq!(crash.evidence[0], "[500] Internal Server Error");
        assert_eq!(crash.evidence[1], "NoMethodError: undefined method total for nil");
        assert!(crash.evidence[2].starts_with("curl -X GET -H 'Authorization: [Filtered]'"));
        assert_eq!(t.findings[1].evidence[1], "Expected 401 or 403, got `200 OK` for `GET /api/v1/reports`");
    }

    #[test]
    fn the_report_says_how_much_was_really_reached() {
        let log = "Warnings:\n  ⚠️ Authentication failed: 79 operations returned only 401/403 responses\n  \
                   ⚠️ Missing test data: 279 operations repeatedly returned 404 responses\n  \
                   ⚠️ Schema validation mismatch: 23 operations mostly rejected generated data\n\n\
                   Test cases:\n  9154 generated, 9154 passed\n";
        let lines = coverage(log, 751);
        assert_eq!(lines[0], "751 operations tested with 9,154 requests");
        assert!(lines[1].contains("279 only ever answered \"not found\""));
        assert!(lines[2].contains("79 only answered \"not allowed\""));
        assert_eq!(lines[4], "  at most 393 were really exercised");
        assert_eq!(coverage("", 3), ["3 operations tested"]);
    }
}
