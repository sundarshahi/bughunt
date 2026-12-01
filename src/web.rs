//! Web app scanning: crawl the running site (katana), then attack its pages and parameters
//! (nuclei): injection and XSS in parameters, exposed files, CORS, cookie flags, security
//! headers, and TLS on https. Only this machine unless another host is named.

use crate::api::{host_of, is_local};
use crate::finding::{Finding, Report, Severity};
use crate::tools::{self, cut};
use crate::{Ctx, Result};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The templates this version was tested with. Everyone on one bughunt version runs the same checks.
const TEMPLATES_TAG: &str = "v10.5.3";
const TEMPLATES_REPO: &str = "https://github.com/projectdiscovery/nuclei-templates.git";
const PROXY_VARS: [&str; 6] = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"];

#[derive(clap::Args)]
pub struct Args {
    /// The running site, e.g. http://localhost:3000
    #[arg(long)]
    pub url: String,
    /// Allow one host that is not this machine: a test environment you own, never production
    #[arg(long, value_name = "HOST")]
    pub allow_host: Option<String>,
    /// How many links deep to crawl
    #[arg(long, default_value_t = 3)]
    pub depth: u32,
    /// The most minutes the whole scan may take
    #[arg(long, default_value_t = 30)]
    pub minutes: u64,
}

pub fn run(a: &Args, ctx: &Ctx) -> Result<Report> {
    let host = host_of(&a.url)
        .filter(|_| a.url.starts_with("http://") || a.url.starts_with("https://"))
        .ok_or_else(|| format!("refusing {:?}: give a plain address like http://localhost:3000", a.url))?;
    let local = is_local(&host);
    let scope = crate::scope::leave(
        &host,
        a.allow_host.as_deref(),
        ctx.scope.as_ref(),
        "this sends thousands of attack requests",
    )?;
    let pace = scope.map(crate::scope::Scope::rate);
    tools::need("katana")?;
    tools::need("nuclei")?;
    let templates = templates()?;
    let elsewhere = elsewhere(&templates)?;
    let out = ctx.out_dir.join(format!("web-{}", host.replace(':', "_")));
    fs::create_dir_all(&out).map_err(|e| format!("could not create {}: {e}", out.display()))?;
    let out = out.canonicalize().map_err(|e| e.to_string())?;
    let mut report = Report::new("web", a.url.clone(), out.display().to_string());
    if let Some(s) = scope {
        report.under(s.line());
    }
    report.open("web", "Web app");
    let limit = a.minutes * 60;

    // 1. Crawl: the pages and the parameters they take.
    let crawl = out.join("crawl.txt");
    let _ = fs::remove_file(&crawl);
    let mut cmd = tool("katana", &out, local, &host);
    let crawl_pace = pace.unwrap_or(50).min(50).to_string();
    cmd.args(["-u", &a.url, "-d", &a.depth.to_string(), "-jc", "-fs", "fqdn", "-duc", "-silent", "-rl", &crawl_pace]);
    cmd.args(["-timeout", "10", "-ct", &format!("{}", (limit / 4).max(60)), "-o"]).arg(&crawl);
    tools::run_for(&mut cmd, &out.join("katana.log"), limit)?;
    let mut urls: Vec<String> =
        tools::read_lossy(&crawl).lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect();
    if !urls.contains(&a.url) {
        urls.insert(0, a.url.clone());
    }
    let with_params = urls.iter().filter(|u| u.contains('?')).count();
    report.say(format!("{} pages found by crawling, {with_params} with parameters to attack", urls.len()));
    fs::write(&crawl, urls.join("\n") + "\n").map_err(|e| e.to_string())?;

    // 2. The site as a whole: exposed files, misconfiguration, known vulnerable software; TLS on https.
    let whole = out.join("site.jsonl");
    let mut cmd = nuclei(&out, local, &host, pace, &elsewhere);
    cmd.args(["-u", &a.url, "-t"]).arg(templates.join("http"));
    if a.url.starts_with("https://") {
        cmd.arg("-t").arg(templates.join("ssl"));
    }
    cmd.arg("-o").arg(&whole);
    run_nuclei(&mut cmd, &out.join("site.log"), limit)?;

    // 3. Every parameter the crawl found: injection, XSS and the like.
    let params = out.join("params.jsonl");
    let mut cmd = nuclei(&out, local, &host, pace, &elsewhere);
    cmd.arg("-l").arg(&crawl).args(["-dast", "-t"]).arg(templates.join("dast")).arg("-o").arg(&params);
    run_nuclei(&mut cmd, &out.join("params.log"), limit)?;

    let mut hits = read_jsonl(&whole)?;
    hits.extend(read_jsonl(&params)?);
    let t = triage(&hits, &a.url);
    report.say(format!("{} checks matched; {} findings after grouping", hits.len(), t.findings.len()));
    if !t.seen.is_empty() {
        report.say(format!("seen (not findings): {}", t.seen.join(", ")));
    }
    if !a.url.starts_with("https://") {
        report.say("plain http: TLS was not checked. Run against the https address to check it.");
    }
    report.findings = t.findings;
    Ok(report)
}

/// The command, run in bughunt's folder, with proxies kept away from a local target.
fn tool(program: &str, out: &Path, local: bool, host: &str) -> Command {
    let mut cmd = tools::niced(program);
    cmd.current_dir(out);
    if local {
        for var in PROXY_VARS {
            cmd.env_remove(var);
        }
        cmd.env("NO_PROXY", host).env("no_proxy", host);
    }
    cmd
}

/// `pace`: the most requests a second, for a host that a scope file names.
fn nuclei(out: &Path, local: bool, host: &str, pace: Option<u32>, elsewhere: &Path) -> Command {
    let mut cmd = tool("nuclei", out, local, host);
    // Checks that ask some other host about the target are never run: only the target is contacted.
    cmd.arg("-exclude-templates").arg(elsewhere);
    let (rate, at_once) = (pace.unwrap_or(150), pace.unwrap_or(25).min(25));
    // -ni: no out-of-band server, so nothing about the target is sent to a third party.
    // dos and intrusive templates are never run; updates are not checked mid-scan.
    cmd.args(["-duc", "-ni", "-etags", "dos,intrusive", "-timeout", "8"]);
    cmd.args(["-rl", &rate.to_string(), "-c", &at_once.to_string()]);
    cmd.args(["-jsonl", "-silent", "-or", "-ot"]);
    cmd
}

fn run_nuclei(cmd: &mut Command, log: &Path, limit: u64) -> Result<()> {
    let ran = tools::run_for(cmd, log, limit)?;
    let said = tools::read_lossy(log);
    if ran.timed_out {
        return Err(format!("nuclei was still running after {limit} seconds; see {}", log.display()));
    }
    if !ran.ok || said.contains("[FTL]") {
        let why =
            said.lines().find(|l| l.contains("[FTL]") || l.contains("[ERR]")).unwrap_or("it stopped with an error");
        return Err(format!("nuclei failed: {}; see {}", cut(why.trim(), 200), log.display()));
    }
    Ok(())
}

fn templates() -> Result<PathBuf> {
    let dir = tools::cache_dir().join("nuclei-templates");
    let marker = dir.join(".bughunt-tag");
    if tools::read_lossy(&marker).trim() == TEMPLATES_TAG {
        return Ok(dir);
    }
    tools::need("git")?;
    let _ = fs::remove_dir_all(&dir);
    let ok = Command::new("git")
        .args([
            "-c",
            "advice.detachedHead=false",
            "clone",
            "-q",
            "--depth",
            "1",
            "--branch",
            TEMPLATES_TAG,
            TEMPLATES_REPO,
        ])
        .arg(&dir)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        let _ = fs::remove_dir_all(&dir);
        return Err(format!("could not fetch the nuclei templates ({TEMPLATES_TAG}) into {}", dir.display()));
    }
    fs::write(&marker, TEMPLATES_TAG).map_err(|e| e.to_string())?;
    Ok(dir)
}

/// Whether a template sends a request to a host it names itself, not to the target: a lookup
/// at a third party, or a login tried against some outside service. Only where a request goes
/// counts: a made-up address sent to the target as a value (an `Origin` to test CORS) does not.
pub fn goes_elsewhere(template: &str) -> bool {
    const PARTS: [&str; 10] =
        ["http:", "requests:", "network:", "tcp:", "dns:", "ssl:", "headless:", "code:", "javascript:", "websocket:"];
    const VERBS: [&str; 7] = ["GET ", "POST ", "PUT ", "HEAD ", "OPTIONS ", "PATCH ", "DELETE "];
    // A literal address: `https://name…`, not `{{BaseURL}}` or `https://{{Hostname}}`.
    let named = |text: &str| {
        let rest = text.strip_prefix("https://").or_else(|| text.strip_prefix("http://"));
        rest.is_some_and(|r| r.starts_with(|c: char| c.is_ascii_alphanumeric()))
    };
    // What comes before the requests is about the template: its links are not requests.
    let mut in_requests = false;
    let mut in_paths = false;
    for line in template.lines() {
        if !in_requests {
            in_requests = PARTS.iter().any(|p| line.starts_with(p));
            continue;
        }
        let text = line.trim_start();
        if text.starts_with("path:") {
            in_paths = true;
            continue;
        }
        if in_paths {
            match text.strip_prefix("- ") {
                Some(item) if named(item.trim_start_matches(['"', '\''])) => return true,
                Some(_) => continue,
                None => in_paths = false,
            }
        }
        // A raw request: its first line, or its Host header, names the host.
        if VERBS.iter().any(|v| text.strip_prefix(v).is_some_and(named)) {
            return true;
        }
        if let Some(host) = text.strip_prefix("Host:").map(str::trim) {
            if host.contains('.') && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') {
                return true;
            }
        }
    }
    false
}

/// The list of those templates, made once for each set of templates.
fn elsewhere(templates: &Path) -> Result<PathBuf> {
    let list = templates.join(".bughunt-elsewhere");
    if list.is_file() {
        return Ok(list);
    }
    let mut found = Vec::new();
    let mut dirs: Vec<PathBuf> = ["http", "ssl", "dast"].iter().map(|d| templates.join(d)).collect();
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|e| e == "yaml") && goes_elsewhere(&tools::read_lossy(&path)) {
                found.push(path.display().to_string());
            }
        }
    }
    found.sort();
    fs::write(&list, found.join("\n") + "\n").map_err(|e| format!("could not write {}: {e}", list.display()))?;
    Ok(list)
}

#[derive(Deserialize, Clone)]
pub struct Hit {
    #[serde(rename = "template-id")]
    template: String,
    #[serde(rename = "matcher-name", default)]
    matcher: Option<String>,
    #[serde(rename = "matched-at", default)]
    matched_at: String,
    #[serde(rename = "extracted-results", default)]
    extracted: Option<Vec<String>>,
    #[serde(rename = "curl-command", default)]
    curl: Option<String>,
    #[serde(rename = "fuzzing_parameter", default)]
    parameter: Option<String>,
    info: Info,
}

#[derive(Deserialize, Clone)]
struct Info {
    name: String,
    severity: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    remediation: Option<String>,
    #[serde(default)]
    reference: Option<serde_json::Value>,
    #[serde(default)]
    classification: Option<Classification>,
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Deserialize, Clone, Default)]
struct Classification {
    #[serde(rename = "cve-id", default)]
    cve: Option<Vec<String>>,
    #[serde(rename = "cwe-id", default)]
    cwe: Option<Vec<String>>,
}

fn read_jsonl(path: &Path) -> Result<Vec<Hit>> {
    let text = tools::read_lossy(path);
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).map_err(|e| format!("{}: {e}", path.display())))
        .collect()
}

pub struct Triage {
    pub findings: Vec<Finding>,
    /// What the scan noticed that is not a weakness: the technology, forms, an API description.
    pub seen: Vec<String>,
}

/// The path of a matched address, without the scheme and host, so a finding keeps its identity.
fn path_of(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    rest.find('/').map(|i| rest[i..].to_string()).unwrap_or_else(|| "/".into())
}

fn sev(word: &str) -> Severity {
    match word {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" => Severity::Medium,
        _ => Severity::Low,
    }
}

/// The kind of weakness a template looks for, from its tags (CWE ids are missing or differ between
/// templates that look for the same thing).
fn kind(h: &Hit) -> &'static str {
    const KINDS: [(&str, &str); 14] = [
        ("xss", "xss"),
        ("sqli", "sqli"),
        ("cmdi", "command"),
        ("rce", "command"),
        ("ssti", "template"),
        ("lfi", "file"),
        ("traversal", "file"),
        ("redirect", "redirect"),
        ("ssrf", "ssrf"),
        ("xxe", "xxe"),
        ("crlf", "crlf"),
        ("exposure", "exposure"),
        ("config", "exposure"),
        ("misconfig", "exposure"),
    ];
    h.info.tags.iter().find_map(|t| KINDS.iter().find(|k| k.0 == t).map(|k| k.1)).unwrap_or("")
}

fn refs(h: &Hit) -> Vec<String> {
    let c = h.info.classification.clone().unwrap_or_default();
    let mut out: Vec<String> = c.cve.unwrap_or_default().into_iter().map(|s| s.to_uppercase()).collect();
    out.extend(c.cwe.unwrap_or_default().into_iter().map(|s| s.to_uppercase()));
    let links: Vec<String> = match &h.info.reference {
        Some(serde_json::Value::Array(a)) => a.iter().filter_map(|v| v.as_str().map(String::from)).collect(),
        Some(serde_json::Value::String(s)) => vec![s.clone()],
        _ => vec![],
    };
    out.extend(links.into_iter().filter(|l| l.starts_with("https://")).take(2));
    out
}

fn finding(
    rule: &str,
    severity: Severity,
    subject: &str,
    message: String,
    evidence: Vec<String>,
    fix: &str,
    references: Vec<String>,
) -> Finding {
    Finding {
        layer: "web",
        severity,
        rule: rule.to_string(),
        subject: subject.to_string(),
        path: None,
        line: None,
        message,
        evidence: evidence.into_iter().filter(|e| !e.is_empty()).map(|e| cut(&e, 300)).collect(),
        fix: Some(fix.to_string()),
        references,
        fingerprint: tools::fingerprint(&["web", rule, &path_of(subject)]),
        status: None,
    }
}

pub fn triage(hits: &[Hit], base: &str) -> Triage {
    let https = base.starts_with("https://");
    let mut findings = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut headers = std::collections::BTreeSet::new();
    let mut cookie: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    // One finding per address and kind of weakness: three templates that all fetched the same .env
    // say one thing, but XSS and command injection on one parameter are two.
    let mut by_place: BTreeMap<String, Hit> = BTreeMap::new();
    for h in hits {
        match h.template.as_str() {
            "http-missing-security-headers" => {
                let name = h.matcher.clone().unwrap_or_default();
                // Only meaningful over https.
                if https || name != "strict-transport-security" {
                    headers.insert(name);
                }
            }
            "cookies-without-httponly" => {
                cookie.entry("HttpOnly").or_default().extend(h.extracted.clone().unwrap_or_default())
            }
            "cookies-without-secure" => {
                cookie.entry("Secure").or_default().extend(h.extracted.clone().unwrap_or_default())
            }
            t if t.starts_with("missing-cookie-samesite") => {
                cookie.entry("SameSite").or_default();
            }
            "cors-misconfig" => {
                let what = h.matcher.clone().unwrap_or_default();
                findings.push(finding(
                    "cors-trusts-other-sites",
                    Severity::Medium,
                    &h.matched_at,
                    format!("Any site can read this site's answers in a visitor's browser ({what})"),
                    vec![h.curl.clone().unwrap_or_default()],
                    "Answer Access-Control-Allow-Origin only for a fixed list of your own origins, never by copying \
                     the request's Origin, and never with credentials for an origin you do not control.",
                    vec!["CWE-942".into(), "https://portswigger.net/web-security/cors".into()],
                ));
            }
            _ if h.info.severity == "info" || h.info.severity == "unknown" => {
                seen.insert(h.info.name.clone());
            }
            _ => {
                let place = format!(
                    "{}?{} {}",
                    path_of(&h.matched_at).split('?').next().unwrap_or(""),
                    h.parameter.clone().unwrap_or_default(),
                    kind(h)
                );
                // The most serious wins; at equal severity, a generic check names it better than one
                // written for a particular product.
                let keep = by_place.get(&place).is_none_or(|old| {
                    (sev(&h.info.severity), !h.template.starts_with("generic"))
                        < (sev(&old.info.severity), !old.template.starts_with("generic"))
                });
                if keep {
                    by_place.insert(place, h.clone());
                }
            }
        }
    }
    for h in by_place.values() {
        let what = match &h.parameter {
            Some(p) => format!("{}: the parameter `{p}`", h.info.name),
            None => h.info.name.clone(),
        };
        let mut evidence = vec![h.matched_at.clone()];
        evidence.extend(h.extracted.clone().unwrap_or_default().into_iter().take(2));
        evidence.push(h.curl.clone().unwrap_or_default());
        let fix = h.info.remediation.clone().unwrap_or_else(|| {
            "Reproduce it with the curl line, then fix the cause in the code or configuration: validate and \
             encode the input, or stop serving the file. Keep the request as a test."
                .into()
        });
        let mut f = finding(&h.template, sev(&h.info.severity), &h.matched_at, what, evidence, &fix, refs(h));
        if let Some(d) = &h.info.description {
            f.evidence.insert(0, cut(d.trim(), 200));
        }
        findings.push(f);
    }
    if !headers.is_empty() {
        let list: Vec<String> = headers.into_iter().collect();
        findings.push(finding(
            "missing-security-headers",
            Severity::Low,
            base,
            format!("{} security headers are not sent", list.len()),
            vec![list.join(", ")],
            "Send them from the web server or the framework for every page: Content-Security-Policy and \
             X-Content-Type-Options first, then X-Frame-Options (or frame-ancestors), Referrer-Policy and, on \
             https, Strict-Transport-Security.",
            vec!["CWE-693".into(), "https://owasp.org/www-project-secure-headers/".into()],
        ));
    }
    if !cookie.is_empty() {
        let names: std::collections::BTreeSet<String> = cookie.values().flatten().cloned().collect();
        let missing: Vec<&str> = cookie.keys().copied().collect();
        let names =
            if names.is_empty() { "a cookie".to_string() } else { names.into_iter().collect::<Vec<_>>().join(", ") };
        let severity = if missing.contains(&"HttpOnly") { Severity::Medium } else { Severity::Low };
        findings.push(finding(
            "cookie-flags-missing",
            severity,
            base,
            format!("{names} is set without {}", missing.join(", ")),
            vec![],
            "Set session cookies with HttpOnly (scripts cannot read them), Secure (only over https) and \
             SameSite=Lax or Strict (not sent from other sites).",
            vec!["CWE-1004".into(), "CWE-614".into(), "https://owasp.org/www-community/HttpOnly".into()],
        ));
    }
    findings.sort_by_key(|f| f.severity);
    Triage { findings, seen: seen.into_iter().collect() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_host_in_scope_is_scanned_at_the_scopes_pace_and_never_with_checks_that_can_take_it_down() {
        let args = |pace| -> Vec<String> {
            let cmd = nuclei(Path::new("/tmp"), false, "shop.example.com", pace, Path::new("/tmp/elsewhere"));
            cmd.get_args().map(|a| a.to_string_lossy().into_owned()).collect()
        };
        let paced = args(Some(10)).join(" ");
        assert!(paced.contains("-rl 10 -c 10") && paced.contains("-etags dos,intrusive"), "{paced}");
        let local = args(None).join(" ");
        assert!(local.contains("-rl 150 -c 25") && local.contains("-etags dos,intrusive"), "{local}");
        assert!(local.contains("-exclude-templates /tmp/elsewhere") && paced.contains("-exclude-templates"), "{local}");
    }

    #[test]
    fn a_check_that_asks_another_host_about_the_target_is_never_run() {
        // Found on the first live run: a tenant lookup sent the target's domain to a login service.
        let lookup = "id: tenant\ninfo:\n  reference:\n    - https://example.com/docs\nhttp:\n  - method: GET\n    path:\n      - \"https://login.example.net/{{Host}}/openid\"\n";
        let raw = "id: spray\ninfo:\n  name: x\nhttp:\n  - raw:\n      - |\n        POST /login HTTP/1.1\n        Host: accounts.example.net\n";
        let own = "id: env\ninfo:\n  reference:\n    - https://example.com/docs\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/.env\"\n  - raw:\n      - |\n        GET / HTTP/1.1\n        Host: {{Hostname}}\n";
        assert!(goes_elsewhere(lookup) && goes_elsewhere(raw));
        assert!(!goes_elsewhere(own), "a link in a template's notes is not a request");
        // Found by the lab: the CORS check sends made-up origins to the target. It was dropped, and a hole missed.
        let cors = "id: cors\nhttp:\n  - raw:\n      - |\n        GET / HTTP/1.1\n        Host: {{Hostname}}\n        Origin: {{origin}}\n    payloads:\n      origin:\n        - \"https://evil.com\"\n";
        assert!(!goes_elsewhere(cors), "an address sent to the target as a value is not a request to it");
        let dir = std::env::temp_dir().join(format!("bughunt-elsewhere-{}", std::process::id()));
        fs::create_dir_all(dir.join("http/a")).unwrap();
        fs::write(dir.join("http/a/lookup.yaml"), lookup).unwrap();
        fs::write(dir.join("http/own.yaml"), own).unwrap();
        let list = tools::read_lossy(&elsewhere(&dir).unwrap());
        assert!(list.ends_with("http/a/lookup.yaml\n") && list.lines().count() == 1, "{list}");
        let _ = fs::remove_dir_all(&dir);
    }

    fn hit(
        template: &str,
        severity: &str,
        at: &str,
        matcher: Option<&str>,
        extra: serde_json::Value,
    ) -> serde_json::Value {
        let mut h = json!({"template-id": template, "matcher-name": matcher, "matched-at": at,
            "curl-command": format!("curl '{at}'"), "info": {"name": format!("{template} name"), "severity": severity}});
        if let Some(o) = extra.as_object() {
            for (k, v) in o {
                h[k] = v.clone();
            }
        }
        h
    }

    fn hits() -> Vec<Hit> {
        serde_json::from_value(json!([
            hit(
                "generic-env",
                "high",
                "http://localhost:3000/.env",
                None,
                json!({"info": {"name": "Env", "severity": "high", "tags": ["config", "exposure", "env"],
                    "classification": {"cwe-id": ["cwe-552"]}}})
            ),
            hit(
                "laravel-env",
                "high",
                "http://localhost:3000/.env",
                None,
                json!({"info": {"name": "Laravel env", "severity": "high", "tags": ["config", "exposure", "laravel"]}})
            ),
            hit(
                "sqli-error-based",
                "critical",
                "http://localhost:3000/products?category=home'",
                None,
                json!({"fuzzing_parameter": "category", "extracted-results": ["sqlite3.OperationalError:"],
                    "info": {"name": "Error based SQL Injection", "severity": "critical", "tags": ["sqli", "error", "dast"]}})
            ),
            hit(
                "reflected-xss",
                "medium",
                "http://localhost:3000/search?q=k%22%3E",
                None,
                json!({"fuzzing_parameter": "q",
                    "info": {"name": "Reflected XSS", "severity": "medium", "tags": ["xss", "rxss", "dast"]}})
            ),
            // The page echoes `|dir` back, which a Windows check can read as command output. Ranked
            // higher, it must not hide the XSS found on the same parameter.
            hit(
                "windows-command-injection",
                "high",
                "http://localhost:3000/search?q=|dir",
                None,
                json!({"fuzzing_parameter": "q",
                    "info": {"name": "Windows Command Injection", "severity": "high", "tags": ["cmdi", "dast", "rce"]}})
            ),
            hit(
                "http-missing-security-headers",
                "info",
                "http://localhost:3000",
                Some("content-security-policy"),
                json!({})
            ),
            hit(
                "http-missing-security-headers",
                "info",
                "http://localhost:3000",
                Some("strict-transport-security"),
                json!({})
            ),
            hit("cookies-without-httponly", "info", "localhost:3000", None, json!({"extracted-results": ["session"]})),
            hit("missing-cookie-samesite-strict", "info", "localhost:3000", None, json!({})),
            hit("cors-misconfig", "info", "http://localhost:3000", Some("arbitrary-origin"), json!({})),
            hit("tech-detect", "info", "http://localhost:3000", Some("python"), json!({})),
        ]))
        .unwrap()
    }

    #[test]
    fn hits_are_grouped_into_findings_that_say_one_thing_each() {
        let t = triage(&hits(), "http://localhost:3000");
        let got: Vec<_> = t.findings.iter().map(|f| (f.rule.as_str(), f.severity)).collect();
        assert_eq!(
            got,
            [
                ("sqli-error-based", Severity::Critical),
                ("generic-env", Severity::High),
                ("windows-command-injection", Severity::High),
                ("cors-trusts-other-sites", Severity::Medium),
                ("reflected-xss", Severity::Medium),
                ("cookie-flags-missing", Severity::Medium),
                ("missing-security-headers", Severity::Low),
            ],
            "one .env finding though two templates hit it; two kinds of weakness on one parameter stay two; \
             the info hits grouped and rated by what they mean"
        );
        let sqli = &t.findings[0];
        assert!(
            sqli.message.ends_with("the parameter `category`")
                && sqli.evidence.iter().any(|e| e.contains("OperationalError"))
        );
        assert_eq!(t.findings[1].references, ["CWE-552"]);
        let headers = t.findings.iter().find(|f| f.rule == "missing-security-headers").unwrap();
        assert_eq!(headers.evidence, ["content-security-policy"], "HSTS means nothing over plain http");
        let cookie = t.findings.iter().find(|f| f.rule == "cookie-flags-missing").unwrap();
        assert_eq!(cookie.message, "session is set without HttpOnly, SameSite");
        assert_eq!(t.seen, ["tech-detect name"]);
        // The same finding on another host keeps its identity: fingerprints ignore the host.
        let other = triage(&hits(), "http://127.0.0.1:3000");
        assert_eq!(t.findings[0].fingerprint, other.findings[0].fingerprint);
    }

    #[test]
    fn over_https_a_missing_hsts_header_counts() {
        let t = triage(&hits(), "https://localhost:3000");
        let headers = t.findings.iter().find(|f| f.rule == "missing-security-headers").unwrap();
        assert_eq!(headers.evidence, ["content-security-policy, strict-transport-security"]);
    }
}
