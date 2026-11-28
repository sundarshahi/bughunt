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
use std::path::{Path, PathBuf};
use std::process::Command;

/// Reads that still change something, leave the app, or need a third party: never called.
/// A word counts at the start of a name part, so `track` covers `email_tracking` but not `soundtracks`.
const SKIP_WORDS: &str = "sign_out|logout|unsubscribe|track|pixel|click|callback|oauth|omniauth|confirm|accept|decline\
|redirect|webhook|export|download|impersonat|letter_opener|good_job|rails|cable|sso|saml|magic|verify|reset|unlock";
/// Controllers that answer without a login on purpose. A word counts only as a whole part of the
/// controller's path: marking too much as open would hide the very finding this layer exists for.
const PUBLIC_WORDS: &str = "public|auth|sessions|registrations|passwords|health|healthz";
use crate::TOKEN_ENV;
/// The version whose report wording this was written against and tested with.
const SCHEMATHESIS: &str = "schemathesis@4.34.4";
const PROXY_VARS: [&str; 6] = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"];
/// What may follow `--`: flags that pace a run or narrow it. Nothing that changes where requests
/// go, which methods are sent, or what is sent with them.
const EXTRA_OK: [&str; 16] = [
    "--rate-limit",
    "--request-timeout",
    "--max-response-time",
    "--max-failures",
    "--workers",
    "--seed",
    "--include-path",
    "--include-path-regex",
    "--exclude-path",
    "--exclude-path-regex",
    "--include-tag",
    "--exclude-tag",
    "--include-operation-id",
    "--exclude-operation-id",
    "--include-name",
    "--exclude-name",
];

fn skip_pattern() -> String {
    format!("(?:^|[/_#:.-])(?:{SKIP_WORDS})")
}

fn public_pattern() -> String {
    format!("(?:^|/)(?:{PUBLIC_WORDS})(?:/|$)")
}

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
    /// Flags for Schemathesis that pace or narrow the run, e.g. `-- --rate-limit 400/m`
    #[arg(last = true)]
    pub extra: Vec<String>,
}

pub fn run(a: &Args, ctx: &Ctx) -> Result<Report> {
    let host = host_of(&a.url).ok_or_else(|| {
        format!("refusing {:?}: give a plain address like http://localhost:3000 (http or https, no login part)", a.url)
    })?;
    let local = is_local(&host);
    if !local && a.allow_host.as_deref().map(str::to_ascii_lowercase) != Some(host.clone()) {
        return Err(format!(
            "refusing {host}: this sends thousands of malformed requests. Pass --allow-host {host} only for a test \
             environment you own, never production."
        ));
    }
    check_extra(&a.extra)?;
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    let cfg = config::load(ctx.config.as_deref(), &cwd)?.api;
    let skip = pattern(&skip_pattern(), &cfg.skip, "api.skip")?;
    let public = pattern(&public_pattern(), &cfg.public, "api.public")?;
    let token = match &a.token_file {
        Some(f) => fs::read_to_string(f).map_err(|e| format!("could not read {}: {e}", f.display()))?,
        None => ctx.token.clone().unwrap_or_default(),
    };
    let token = token.trim();
    tools::need("uvx")?;

    let out = ctx.out_dir.join(format!("api-{}", host.replace(':', "_")));
    fs::create_dir_all(&out).map_err(|e| format!("could not create {}: {e}", out.display()))?;
    let mut report = Report::new("api", a.url.clone(), out.display().to_string());
    report.open("api", "Attack the API");

    let (spec, described_by) = match (&a.spec, &a.rails_routes) {
        (Some(spec), _) => {
            let text = fs::read_to_string(spec).map_err(|e| format!("could not read {}: {e}", spec.display()))?;
            if let Some(elsewhere) = remote_ref(&text) {
                return Err(format!(
                    "{} points at {elsewhere}: bughunt will not fetch part of a description from another host. Put it in the file.",
                    spec.display()
                ));
            }
            (spec.clone(), spec.clone())
        }
        (None, Some(routes)) => {
            let text = fs::read_to_string(routes).map_err(|e| format!("could not read {}: {e}", routes.display()))?;
            let methods: &[&str] = if a.write { &["GET", "POST", "PUT", "PATCH", "DELETE"] } else { &["GET"] };
            let prefix = cfg.path_prefix.as_deref().unwrap_or("/api/");
            let r = routes_to_openapi(&text, methods, prefix, &skip, &public);
            if r.ops == 0 {
                return Err(format!("no routes under {prefix} in {}", routes.display()));
            }
            report.say(format!("{} operations read from the routes, {} marked as needing no login", r.ops, r.open));
            report.say(format!(
                "  left out: {} by the list of routes never to call, {} not under {prefix}, {} that cannot be described",
                r.skipped, r.elsewhere, r.odd
            ));
            let path = out.join("openapi.json");
            fs::write(&path, format!("{:#}\n", r.doc))
                .map_err(|e| format!("could not write {}: {e}", path.display()))?;
            (path, routes.clone())
        }
        (None, None) => return Err("give --spec or --rails-routes".into()),
    };

    // bughunt's own settings file is always given, so one lying in the working folder is never
    // picked up: such a file can load code and send every request somewhere else.
    let mut settings = String::new();
    if !token.is_empty() {
        // The token reaches Schemathesis through the environment, never on a command line,
        // where every other process on the machine could read it.
        settings.push_str(&format!("headers = {{ Authorization = \"Bearer ${{{TOKEN_ENV}}}\" }}\n"));
    }
    if !a.write {
        // Without this, every path is also probed with the methods it does not list:
        // DELETE, POST, PUT and PATCH, with the login token.
        settings.push_str("\n[phases.coverage]\nunexpected-methods = []\n");
    }
    let settings_file = out.join("schemathesis.toml");
    fs::write(&settings_file, settings).map_err(|e| format!("could not write {}: {e}", settings_file.display()))?;

    let junit = out.join("junit.xml");
    let log = out.join("run.log");
    let _ = fs::remove_file(&junit);
    let mut cmd = Command::new("uvx");
    cmd.args(["--quiet", SCHEMATHESIS, "--config-file"]).arg(&settings_file);
    if !token.is_empty() {
        cmd.env(TOKEN_ENV, token);
    }
    if local {
        // A proxy set in the environment would carry every request, and the token, to another host.
        for var in PROXY_VARS {
            cmd.env_remove(var);
        }
        cmd.env("NO_PROXY", &host).env("no_proxy", &host);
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
    // A server can echo the token back in an error. It stays out of everything bughunt keeps.
    for file in [&log, &junit] {
        scrub_file(file, token);
    }

    let xml = fs::read_to_string(&junit).map_err(|_| format!("the run did not finish; see {}", log.display()))?;
    let cases = parse_junit(&xml).map_err(|e| format!("{}: {e}", junit.display()))?;
    let untested: Vec<&Case> = cases.iter().filter(|c| !c.errors.is_empty()).collect();
    let first_error =
        |c: &Case| c.errors[0].lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("no reason given").to_string();
    if cases.is_empty() {
        return Err(format!(
            "no operation was tested: the description has none this run may call; see {}",
            log.display()
        ));
    }
    if untested.len() == cases.len() {
        return Err(format!("nothing could be tested: {}; see {}", first_error(untested[0]), log.display()));
    }
    let mut t = triage(&cases);
    for line in coverage(&tools::read_lossy(&log), (cases.len() - untested.len()) as u64) {
        report.say(line);
    }
    if t.not_a_method > 0 {
        report.say(format!(
            "{} answers of 501 to an HTTP method that does not exist were dropped: refusing it is correct",
            t.not_a_method
        ));
    }
    if t.rate_limited > 0 {
        report.say(format!(
            "{} checks were answered 429 (rate limited) and prove nothing: rerun with -- --rate-limit 400/m",
            t.rate_limited
        ));
    }
    if !untested.is_empty() {
        let why = format!("{} of {} operations could not be tested", untested.len(), cases.len());
        report.could_not_run("api", "Attack the API: not tested", why);
        for case in untested.iter().take(10) {
            report.say(format!("  {}: {}", case.name, tools::cut(&first_error(case), 200)));
        }
    }
    let described_by = described_by.display().to_string();
    for f in &mut t.findings {
        // The file that describes the operation, so a dashboard has somewhere to hang the finding.
        f.path = Some(described_by.clone());
        f.line = Some(1);
        f.message = scrub(&f.message, token);
        for line in &mut f.evidence {
            *line = scrub(line, token);
        }
    }
    report.findings = t.findings;
    Ok(report)
}

fn check_extra(extra: &[String]) -> Result<()> {
    for arg in extra.iter().filter(|a| a.starts_with('-')) {
        let flag = arg.split('=').next().unwrap_or(arg);
        if !EXTRA_OK.contains(&flag) {
            return Err(format!(
                "{flag} cannot follow `--`: only flags that pace or narrow the run are passed on ({})",
                EXTRA_OK.join(", ")
            ));
        }
    }
    Ok(())
}

/// A description can pull parts of itself from an address. That would be a request to a host
/// the guard never saw.
fn remote_ref(spec: &str) -> Option<String> {
    let re = Regex::new(r#"\$ref["']?\s*:\s*["']?((?i:https?)://[^"'\s#]+)"#).unwrap();
    re.captures(spec).map(|c| c[1].to_string())
}

fn scrub(text: &str, token: &str) -> String {
    if token.is_empty() {
        text.to_string()
    } else {
        text.replace(token, "[Filtered]")
    }
}

fn scrub_file(path: &Path, token: &str) {
    if token.is_empty() {
        return;
    }
    let text = tools::read_lossy(path);
    if text.contains(token) {
        let _ = fs::write(path, text.replace(token, "[Filtered]"));
    }
}

/// The host a request to this address would reach, for addresses of one plain shape only:
/// `http(s)://name[:port]/…` or `http(s)://[v6][:port]/…`.
///
/// Anything else is refused, not interpreted: a login part (`user@`), escapes, text after a
/// bracket, an impossible port. Each of those is read differently by some client, and
/// `http://localhost:80@example.com/` goes to example.com.
pub fn host_of(url: &str) -> Option<String> {
    if url.chars().any(|c| c == '\\' || c.is_whitespace() || c.is_control()) {
        return None;
    }
    let (scheme, rest) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    let (host, port) = match authority.strip_prefix('[') {
        Some(v6) => {
            let (inside, after) = v6.split_once(']')?;
            // Brackets are for IPv6 only: `[127.0.0.1]` is not an address.
            let numeric = inside.contains(':') && inside.chars().all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.');
            (numeric.then_some(inside)?, after)
        }
        None => {
            let (name, after) = authority.split_at(authority.find(':').unwrap_or(authority.len()));
            let plain = !name.is_empty()
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
                && !name.starts_with(['.', '-'])
                && !name.ends_with(['.', '-'])
                && !name.contains("..")
                // International names are written as `xn--` labels, and a malformed one is read
                // differently by different clients. A local name never needs one.
                && !name.split('.').any(|label| label.len() >= 4 && label[..4].eq_ignore_ascii_case("xn--"));
            (plain.then_some(name)?, after)
        }
    };
    if !port.is_empty() {
        let digits = port.strip_prefix(':')?;
        let real = !digits.is_empty() && digits.len() <= 5 && digits.chars().all(|c| c.is_ascii_digit());
        if !real || digits.parse::<u32>().ok()? > 65_535 {
            return None;
        }
    }
    Some(host.to_ascii_lowercase())
}

pub fn is_local(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1") || host.ends_with(".localhost") || host.ends_with(".test")
}

/// What a routes listing came to.
pub struct Routes {
    pub doc: Value,
    pub ops: usize,
    /// Operations marked as needing no login.
    pub open: usize,
    /// Left out because the route is on the list never to call.
    pub skipped: usize,
    /// Left out because the route is not under the prefix.
    pub elsewhere: usize,
    /// Left out because the path cannot be described truthfully.
    pub odd: usize,
}

/// `bin/rails routes` text as a minimal OpenAPI document.
///
/// ponytail: paths, path parameters and "needs a login or not" only. No request or response shapes,
/// so body fuzzing is blind; pass a real `--spec` when write-method fuzzing matters.
pub fn routes_to_openapi(routes: &str, methods: &[&str], prefix: &str, skip: &Regex, public: &Regex) -> Routes {
    let verb = "GET|POST|PUT|PATCH|DELETE";
    let line = Regex::new(&format!(r"\b((?:{verb})(?:\|(?:{verb}))*)\s+(/\S*)\s+(\S+)#(\S+)")).unwrap();
    let param = Regex::new(r":([A-Za-z_]\w*)").unwrap();
    let mut paths: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    let mut r = Routes { doc: Value::Null, ops: 0, open: 0, skipped: 0, elsewhere: 0, odd: 0 };
    for m in routes.lines().filter_map(|l| line.captures(l)) {
        let (controller, action) = (&m[3], &m[4]);
        let uri = m[2].replace("(.:format)", "");
        let target = format!("{controller}#{action}");
        // `GET|POST /x` is one line for two operations.
        for verb in m[1].split('|').filter(|v| methods.contains(v)) {
            if !uri.starts_with(prefix) {
                r.elsewhere += 1;
                continue;
            }
            if skip.is_match(&uri) || skip.is_match(&target) {
                r.skipped += 1;
                continue;
            }
            // Only what a route can be: plain segments and `:name` parts. Anything else cannot be
            // described truthfully, so it is left out.
            let plain =
                uri.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '.' | '~' | ':'));
            if !plain || param.replace_all(&uri, "").contains(':') {
                r.odd += 1;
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
                r.ops += 1;
                r.open += usize::from(is_public);
            }
        }
    }
    r.doc = json!({
        "openapi": "3.0.3",
        "info": {"title": "route-derived", "version": "0"},
        "paths": paths,
        "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
    });
    r
}

pub struct Case {
    pub name: String,
    /// The operation ran and something was wrong with its answers.
    pub failures: Vec<String>,
    /// The operation could not be tested at all: no connection, a broken description.
    pub errors: Vec<String>,
}

pub fn parse_junit(xml: &str) -> Result<Vec<Case>> {
    let mut reader = Reader::from_str(xml);
    let mut cases: Vec<Case> = Vec::new();
    // Which list the text being read belongs to: Some(true) for an error, Some(false) for a failure.
    let mut inside: Option<bool> = None;
    loop {
        let event = reader.read_event().map_err(|e| e.to_string())?;
        let empty = matches!(event, Event::Empty(_));
        match event {
            Event::Start(e) | Event::Empty(e) if e.name().as_ref() == b"testcase" => {
                let mut name = String::new();
                for attr in e.attributes().flatten() {
                    if attr.key.as_ref() == b"name" {
                        name = attr.unescape_value().map_err(|e| e.to_string())?.into_owned();
                    }
                }
                cases.push(Case { name, failures: Vec::new(), errors: Vec::new() });
            }
            Event::Start(e) | Event::Empty(e) if matches!(e.name().as_ref(), b"failure" | b"error") => {
                let is_error = e.name().as_ref() == b"error";
                // A self-closing element has only its message. It is still not a pass.
                let mut said = String::new();
                for attr in e.attributes().flatten().filter(|a| a.key.as_ref() == b"message") {
                    said = attr.unescape_value().map_err(|e| e.to_string())?.into_owned();
                }
                if let Some(case) = cases.last_mut() {
                    let list = if is_error { &mut case.errors } else { &mut case.failures };
                    list.push(if empty { said } else { String::new() });
                }
                inside = (!empty).then_some(is_error);
            }
            Event::End(e) if matches!(e.name().as_ref(), b"failure" | b"error") => inside = None,
            Event::Text(t) => {
                if let (Some(is_error), Some(case)) = (inside, cases.last_mut()) {
                    let text = t.unescape().map_err(|e| e.to_string())?;
                    let list = if is_error { &mut case.errors } else { &mut case.failures };
                    if let Some(last) = list.last_mut() {
                        last.push_str(&text);
                    }
                }
            }
            Event::CData(t) => {
                if let (Some(is_error), Some(case)) = (inside, cases.last_mut()) {
                    let list = if is_error { &mut case.errors } else { &mut case.failures };
                    if let Some(last) = list.last_mut() {
                        last.push_str(&String::from_utf8_lossy(&t));
                    }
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
                    fix: advice(&rule).map(|(fix, _)| fix.to_string()),
                    references: advice(&rule)
                        .map(|(_, refs)| refs.iter().map(|r| r.to_string()).collect())
                        .unwrap_or_default(),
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

/// What to do about each kind of API finding, and the weakness it is.
fn advice(rule: &str) -> Option<(&'static str, &'static [&'static str])> {
    match rule {
        "server-error" => Some((
            "Run the curl line and read the server log for the exception. Check the input where it arrives and answer \
             4xx for what the operation cannot handle. Keep the request as a test.",
            &["CWE-755", "CWE-20"],
        )),
        "login-not-checked" => Some((
            "Add the login check to this operation, with a test that a request without a login gets 401. If it is \
             meant to be open, say so in the API description so it stops being reported.",
            &["CWE-306", "OWASP API2:2023 Broken Authentication"],
        )),
        _ => None,
    }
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
        Some(n) => format!("{} operations tested with {} generated cases", thousands(operations), thousands(n)),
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
            ("http://example.com/#@localhost", "example.com"),
            ("http://example.com?x=@localhost", "example.com"),
            ("http://localhost.example.com", "localhost.example.com"),
            ("http://127.0.0.1.nip.io:3000", "127.0.0.1.nip.io"),
            ("HTTP://LOCALHOST.EXAMPLE.COM", "localhost.example.com"),
            ("http://[::ffff:10.0.0.1]/", "::ffff:10.0.0.1"),
        ];
        for (url, host) in elsewhere {
            assert_eq!(host_of(url).as_deref(), Some(host), "{url}");
            assert!(!is_local(host), "{url}");
        }
        // Refused outright: each is read differently by some client.
        for unreadable in [
            "localhost:3000",
            "ftp://localhost",
            "http://",
            "http://localhost\\@example.com",
            "http://local host",
            "http://localhost:80@example.com/",
            "http://localhost@example.com",
            "http://user:pw@localhost/",
            // Found by fuzzing bughunt with itself: text after the bracket was ignored.
            "http://[::1]tp://[::1]:3000/",
            "http://[::1]example.com/",
            "http://[127.0.0.1]",
            "http://[::1",
            "http://[]/",
            "http://localhost:99999",
            "http://localhost:",
            "http://localhost:80a",
            "http://localhost.",
            "http://.localhost",
            "http://a..test",
            "https://shop.XN--t.localhost/",
            "http://xn--bcher-kva.test",
            "http://%6cocalhost",
            "http://example.com%2f.test",
            "http://example.com;.test",
            "http://ｌocalhost",
        ] {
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

    fn built_in() -> (Regex, Regex) {
        let none: [String; 0] = [];
        (pattern(&skip_pattern(), &none, "api.skip").unwrap(), pattern(&public_pattern(), &none, "api.public").unwrap())
    }

    fn convert(methods: &[&str]) -> (Value, usize, usize) {
        let (skip, public) = built_in();
        let r = routes_to_openapi(ROUTES, methods, "/api/", &skip, &public);
        assert_eq!((r.skipped, r.elsewhere, r.odd), (2, 1, 1), "the export and sign-out routes, the root, the glob");
        (r.doc, r.ops, r.open)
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
    fn a_route_that_cannot_be_described_truthfully_is_left_out() {
        // Found by fuzzing bughunt with itself: a stray `:` or `{` went into the description as it was.
        let odd = "x GET /api/v1/ordhttps://.:forma%40 api/v1/orders#show\n\
                   x GET /api/v1/a{b}/:id api/v1/orders#show\n\
                   x GET /api/v1/time/12:30 api/v1/orders#show\n\
                   x GET /api/v1/files/:id.:ext api/v1/files#show\n";
        let (skip, public) = built_in();
        let r = routes_to_openapi(odd, &["GET"], "/api/", &skip, &public);
        let paths: Vec<_> = r.doc["paths"].as_object().unwrap().keys().cloned().collect();
        assert_eq!((paths, r.ops, r.odd), (vec!["/api/v1/files/{id}.{ext}".to_string()], 1, 3));
    }

    #[test]
    fn a_word_on_the_lists_counts_only_as_a_word() {
        // Found by review: "sso" hid /lessons, "track" hid /soundtracks, and "auth" switched the
        // login check off for /authors.
        let routes = "\
            x GET /api/v1/lessons api/v1/lessons#index\n\
            x GET /api/v1/soundtracks api/v1/soundtracks#index\n\
            x GET /api/v1/applicable_taxes api/v1/applicable_taxes#index\n\
            x GET /api/v1/associations api/v1/associations#index\n\
            x GET /api/v1/authors api/v1/authors#index\n\
            x GET /api/v1/bookings api/v1/bookings#index\n\
            x GET /api/v1/publications api/v1/publications#index\n\
            x GET /api/v1/sso/start api/v1/sso#start\n\
            x GET /api/v1/email_tracking/open api/v1/email_tracking#open\n\
            x GET /api/v1/orders/export api/v1/orders#export\n\
            x GET /api/v1/public/prices api/v1/public/prices#index\n\
            x GET /api/v1/auth/status api/v1/auth/sessions#show\n\
            x POST|GET /api/v1/lookup api/v1/lookup#run\n";
        let (skip, public) = built_in();
        let r = routes_to_openapi(routes, &["GET", "POST"], "/api/", &skip, &public);
        let paths = r.doc["paths"].as_object().unwrap();
        for kept in
            ["lessons", "soundtracks", "applicable_taxes", "associations", "authors", "bookings", "publications"]
        {
            let op = &paths[&format!("/api/v1/{kept}")]["get"];
            assert!(op.get("security").is_some(), "{kept} needs a login");
        }
        assert_eq!((r.skipped, r.open), (3, 2), "sso, tracking and export are never called; public and auth are open");
        let lookup = paths["/api/v1/lookup"].as_object().unwrap();
        assert_eq!(lookup.keys().map(String::as_str).collect::<Vec<_>>(), ["get", "post"], "one line, two operations");
    }

    #[test]
    fn only_flags_that_pace_or_narrow_a_run_may_follow_the_dashes() {
        let args = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(check_extra(&args(&[
            "--rate-limit",
            "400/m",
            "--exclude-path-regex=^/api/v1/admin",
            "--workers",
            "1"
        ]))
        .is_ok());
        for moves_the_run in [
            "--url",
            "-u",
            "--proxy",
            "--include-method",
            "--config-file",
            "-H",
            "--header",
            "--phases",
            "--checks",
            "--auth",
        ] {
            let err = check_extra(&args(&[moves_the_run, "x"])).unwrap_err();
            assert!(err.starts_with(&format!("{moves_the_run} cannot follow")), "{err}");
        }
        assert!(check_extra(&args(&["--url=http://example.com"])).is_err());
    }

    #[test]
    fn a_description_that_fetches_from_another_host_is_noticed() {
        assert_eq!(
            remote_ref(r##"{"$ref": "http://example.com/schema.json#/x"}"##).as_deref(),
            Some("http://example.com/schema.json")
        );
        assert_eq!(remote_ref("  $ref: 'HTTPS://example.com/a.yaml'").as_deref(), Some("HTTPS://example.com/a.yaml"));
        assert_eq!(remote_ref(r##"{"$ref": "#/components/schemas/Order"}"##), None);
        assert_eq!(remote_ref(r##"{"description": "see https://example.com"}"##), None);
    }

    #[test]
    fn what_could_not_be_tested_is_kept_apart_from_what_failed() {
        let xml = r#"<testsuites><testsuite name="s">
<testcase name="GET /api/a"><error type="error" message="Network Error">Network Error

    Connection refused</error></testcase>
<testcase name="GET /api/b"><failure message="ST101 Server error"/></testcase>
<testcase name="GET /api/c"><error message="Schema Loading Error"/></testcase>
<testcase name="GET /api/d"/>
</testsuite></testsuites>"#;
        let cases = parse_junit(xml).unwrap();
        let shape: Vec<_> = cases.iter().map(|c| (c.name.as_str(), c.failures.len(), c.errors.len())).collect();
        assert_eq!(shape, [("GET /api/a", 0, 1), ("GET /api/b", 1, 0), ("GET /api/c", 0, 1), ("GET /api/d", 0, 0)]);
        assert!(cases[0].errors[0].contains("Connection refused"));
        assert_eq!(cases[2].errors[0], "Schema Loading Error");
        // A failure with no text is still a failure, never a pass.
        let t = triage(&cases);
        assert_eq!(t.findings.iter().map(|f| f.subject.as_str()).collect::<Vec<_>>(), ["GET /api/b"]);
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
        assert_eq!(lines[0], "751 operations tested with 9,154 generated cases");
        assert!(lines[1].contains("279 only ever answered \"not found\""));
        assert!(lines[2].contains("79 only answered \"not allowed\""));
        assert_eq!(lines[4], "  at most 393 were really exercised");
        assert_eq!(coverage("", 3), ["3 operations tested"]);
    }
}
