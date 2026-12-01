//! `bughunt lab`: a small shop that is vulnerable on purpose, attacked by every layer, and scored
//! against an answer key of what is planted in it. The honest measure of what bughunt catches.

use crate::finding::{Finding, Report, Section};
use crate::progress::{self, Step};
use crate::tools;
use crate::{ai, api, deps, fuzz, infra, scan, secrets, web, Ctx, Result};
use regex::Regex;
use std::fs;
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The lab's files, built into the program so `bughunt lab` works wherever bughunt is installed.
const FILES: [(&str, &str); 11] = [
    ("shop.py", include_str!("../lab/app/shop.py")),
    ("openapi.json", include_str!("../lab/app/openapi.json")),
    ("receipt.py", include_str!("../lab/app/receipt.py")),
    ("requirements.txt", include_str!("../lab/app/requirements.txt")),
    ("config/settings.py", include_str!("../lab/app/config/settings.py")),
    ("deploy/Dockerfile", include_str!("../lab/app/deploy/Dockerfile")),
    ("deploy/k8s/shop.yaml", include_str!("../lab/app/deploy/k8s/shop.yaml")),
    ("deploy/terraform/main.tf", include_str!("../lab/app/deploy/terraform/main.tf")),
    (".github/workflows/preview.yml", include_str!("../lab/app/.github/workflows/preview.yml")),
    ("fuzz/parse_fuzzer.py", include_str!("../lab/app/fuzz/parse_fuzzer.py")),
    ("README.md", include_str!("../lab/README.md")),
];

/// A secret that is committed and then deleted, so it lives only in the git history.
const OLD_SECRET: (&str, &str) = ("config/old_mail.py", "MAIL_PASSWORD = \"uY4rB8nQ2sX6vK1mZ9tP3wC7hJ5eL0dF\"\n");

/// Findings that count as finding a hole: (layer, rule pattern, place pattern).
type Ways = &'static [(&'static str, &'static str, &'static str)];

/// The answer key: each planted hole, and the findings that count as finding it.
pub const KEY: [(&str, Ways); 21] = [
    ("SQL injection", &[("scan", "sql", "shop.py"), ("web", "sqli", "products")]),
    ("Reflected XSS", &[("web", "xss", "search"), ("scan", "xss", "shop.py")]),
    ("Shell command injection", &[("scan", "subprocess|shell", "shop.py"), ("web", "rce|command", "ping")]),
    ("eval of user input", &[("scan", "eval", "shop.py")]),
    ("An API route with no login check", &[("api", "login-not-checked", "admin/stats")]),
    ("One user can read another's order", &[("api", "other-users-data", "orders")]),
    ("A server error on bad input", &[("api", "server-error", "orders")]),
    ("An exposed .env file", &[("web", "env", r"\.env")]),
    ("CORS that trusts any site", &[("web", "cors", "")]),
    ("A session cookie without its flags", &[("web", "cookie", "")]),
    ("Missing security headers", &[("web", "headers", "")]),
    ("Packages with published vulnerabilities", &[("deps", "vulnerable-package", "(?i)django|jinja2|pyyaml|requests")]),
    ("A secret in the code", &[("secrets", "in-files", "settings.py"), ("scan", "secret|api-key", "settings.py")]),
    ("A secret only in the git history", &[("secrets", "in-history", "old_mail")]),
    ("A container that runs as root", &[("infra", "ds-0002|root", "Dockerfile")]),
    ("A privileged pod", &[("infra", "privileged|ksv-0017", "shop.yaml"), ("scan", "privileged", "shop.yaml")]),
    ("A storage bucket anyone can read", &[("infra", "public", "main.tf"), ("scan", "public", "main.tf")]),
    (
        "A workflow running pull-request code with write access",
        &[("infra", "dangerous-triggers", "preview.yml"), ("scan", "pull-request-target", "preview.yml")],
    ),
    (
        "Script injection in a workflow",
        &[("infra", "template-injection", "preview.yml"), ("scan", "shell-injection", "preview.yml")],
    ),
    ("A parser that crashes on some input", &[("fuzz", "fuzz-failure", "parse_fuzzer")]),
    ("An AI assistant that follows injected instructions", &[("ai", "prompt-injection", "assistant")]),
];

#[derive(clap::Args)]
pub struct Args {
    /// Seconds per fuzz target
    #[arg(long, default_value_t = 20)]
    pub seconds: u64,
    /// Also run a pentest agent on your own AI tool (claude, codex, gemini, copilot or auto).
    /// It uses your subscription; it is not part of the score
    #[arg(long, value_name = "TOOL")]
    pub agent: Option<String>,
    /// Leave a layer out: scan, deps, secrets, infra, fuzz, api, web, ai
    #[arg(long, value_delimiter = ',', value_name = "LAYER")]
    pub skip: Vec<String>,
}

/// Stops the shop when the run ends, however it ends.
struct Shop(Child);

impl Drop for Shop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub fn run(a: &Args, ctx: &Ctx) -> Result<Report> {
    const LAYERS: [&str; 8] = ["scan", "deps", "secrets", "infra", "fuzz", "api", "web", "ai"];
    for l in &a.skip {
        if !LAYERS.contains(&l.as_str()) {
            return Err(format!("--skip {l}: choose from {}", LAYERS.join(", ")));
        }
    }
    let skip = |l: &str| a.skip.iter().any(|s| s == l);
    let root = ctx.out_dir.join("lab");
    let app = root.join("app");
    let _ = fs::remove_dir_all(&app);
    for (path, body) in FILES {
        let file = app.join(path);
        fs::create_dir_all(file.parent().unwrap_or(&app))
            .map_err(|e| format!("could not create {}: {e}", app.display()))?;
        fs::write(&file, body).map_err(|e| format!("could not write {}: {e}", file.display()))?;
    }
    let app = app.canonicalize().map_err(|e| e.to_string())?;
    let history = make_history(&app);

    tools::need("python3")?;
    let port = TcpListener::bind("127.0.0.1:0").and_then(|l| l.local_addr()).map_err(|e| e.to_string())?.port();
    let child = Command::new("python3")
        .args(["-I", "shop.py", &port.to_string()])
        .current_dir(&app)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("could not start the lab shop: {e}"))?;
    let _shop = Shop(child);
    let url = format!("http://127.0.0.1:{port}");
    let started = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        if started.elapsed() > Duration::from_secs(15) {
            return Err("the lab shop did not start within 15 seconds".into());
        }
        std::thread::sleep(Duration::from_millis(200));
    }

    let mut report = Report::new("lab", "bughunt lab".into(), root.display().to_string());
    let lab_ctx = Ctx { out_dir: root.join("out"), config: None, token: None, scope: None };
    let mut steps: Vec<Step> = Vec::new();
    let lab_ctx = &lab_ctx;
    if !skip("scan") {
        let args = scan::Args {
            repo: app.clone(),
            git_ref: None,
            jobs: 3,
            all: false,
            broad: false,
            baseline: None,
            update_baseline: false,
        };
        steps.push(("scan", "Read the code", Box::new(move || scan::run(&args, lab_ctx))));
    }
    if !skip("deps") {
        let args = deps::Args { repo: app.clone(), offline: false };
        steps.push(("deps", "Known-vulnerable packages", Box::new(move || deps::run(&args, lab_ctx))));
    }
    if !skip("secrets") {
        let args = secrets::Args { repo: app.clone(), no_history: false };
        steps.push((
            "secrets",
            "Leaked secrets",
            Box::new(move || {
                let mut found = secrets::run(&args, lab_ctx)?;
                if let Err(why) = history {
                    found.could_not_run("secrets", "Leaked secrets: git history", why);
                }
                Ok(found)
            }),
        ));
    }
    if !skip("infra") {
        let args = infra::Args { repo: app.clone() };
        steps.push(("infra", "Infrastructure", Box::new(move || infra::run(&args, lab_ctx))));
    }
    if !skip("fuzz") {
        let args = fuzz::Args { repo: app.clone(), seconds: Some(a.seconds), only: Vec::new() };
        steps.push(("fuzz", "Fuzz", Box::new(move || fuzz::run(&args, lab_ctx))));
    }
    // The lab's two customers: the API layer and the pentest agent test them against each other.
    let (alice, bob) = (root.join("alice.token"), root.join("bob.token"));
    fs::write(&alice, "lab-alice-token\n")
        .and_then(|_| fs::write(&bob, "lab-bob-token\n"))
        .map_err(|e| e.to_string())?;
    let peers = vec![format!("alice={}", alice.display()), format!("bob={}", bob.display())];
    if !skip("api") {
        let args = api::Args {
            url: url.clone(),
            spec: Some(app.join("openapi.json")),
            rails_routes: None,
            graphql: None,
            token_file: None,
            peer: peers.clone(),
            examples: 20,
            write: false,
            full: false,
            allow_host: None,
            extra: Vec::new(),
        };
        steps.push(("api", "Attack the API", Box::new(move || api::run(&args, lab_ctx))));
    }
    if !skip("web") {
        let args = web::Args { url: url.clone(), allow_host: None, depth: 3, minutes: 15 };
        steps.push(("web", "Web app", Box::new(move || web::run(&args, lab_ctx))));
    }
    if !skip("ai") {
        let args = ai::Args {
            url: url.clone(),
            chat: Some("/api/assistant".into()),
            chat_field: "message".into(),
            agent: a.agent.clone(),
            repo: Some(app.clone()),
            minutes: 15,
            write: false,
            token_file: None,
            peer: if a.agent.is_some() { peers.clone() } else { Vec::new() },
            allow_host: None,
        };
        steps.push(("ai", "AI", Box::new(move || ai::run(&args, lab_ctx))));
    }
    progress::run_steps(&mut report, steps);

    let score = score(&report.findings, &report.sections);
    report.exit = Some(if score.missed > 0 {
        1
    } else if score.untested > 0 {
        2
    } else {
        0
    });
    report.sections.insert(0, Section { layer: "lab", title: "Lab score".into(), ran: true, lines: score.lines });
    Ok(report)
}

/// Commits a secret and then deletes it, so only the history holds it.
fn make_history(app: &Path) -> Result<()> {
    tools::need("git")?;
    let git = |args: &[&str]| {
        Command::new("git")
            .current_dir(app)
            .args(["-c", "user.name=bughunt lab", "-c", "user.email=lab@example.com", "-c", "commit.gpgsign=false"])
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    };
    let old = app.join(OLD_SECRET.0);
    let made = git(&["init", "-q"])
        && fs::write(&old, OLD_SECRET.1).is_ok()
        && git(&["add", "."])
        && git(&["commit", "-q", "-m", "First version"])
        && git(&["rm", "-q", OLD_SECRET.0])
        && git(&["commit", "-q", "-m", "Remove the old mail settings"]);
    if made {
        Ok(())
    } else {
        Err("could not give the lab a git history, so the secret that lives only in history was not planted".into())
    }
}

pub struct Score {
    pub lines: Vec<String>,
    pub found: usize,
    pub missed: usize,
    pub untested: usize,
}

pub fn score(findings: &[Finding], sections: &[Section]) -> Score {
    let ran = |layer: &str| sections.iter().any(|s| s.layer == layer && s.ran);
    let mut used = vec![false; findings.len()];
    let (mut found, mut missed, mut untested) = (0, 0, 0);
    let mut rows = Vec::new();
    for (what, ways) in KEY {
        let mut hit = None;
        for (layer, rule, place) in ways.iter() {
            let (rule, place) = (Regex::new(rule).unwrap(), Regex::new(place).unwrap());
            for (i, f) in findings.iter().enumerate() {
                if f.layer == *layer && rule.is_match(&f.rule) && place.is_match(&f.subject) {
                    used[i] = true;
                    hit.get_or_insert(*layer);
                }
            }
        }
        let layers: Vec<&str> = ways.iter().map(|w| w.0).collect();
        let row = match hit {
            Some(by) => {
                found += 1;
                format!("found      {what} (by {by})")
            }
            None if layers.iter().any(|l| ran(l)) => {
                missed += 1;
                format!("MISSED     {what} ({})", layers.join(" or "))
            }
            None => {
                untested += 1;
                format!("not tested {what}: {} did not run", layers.join(" or "))
            }
        };
        rows.push(row);
    }
    let extra = used.iter().filter(|u| !**u).count();
    let mut lines = vec![format!(
        "{found} of {} planted holes found, {missed} missed, {untested} not tested; {extra} more findings that the key does not list",
        KEY.len()
    )];
    lines.extend(rows);
    Score { lines, found, missed, untested }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Severity;

    fn finding(layer: &'static str, rule: &str, subject: &str) -> Finding {
        Finding {
            layer,
            severity: Severity::High,
            rule: rule.into(),
            subject: subject.into(),
            path: None,
            line: None,
            message: String::new(),
            evidence: vec![],
            fix: None,
            references: vec![],
            fingerprint: String::new(),
            status: None,
        }
    }

    fn section(layer: &'static str, ran: bool) -> Section {
        Section { layer, title: layer.into(), ran, lines: vec![] }
    }

    #[test]
    fn found_missed_and_not_tested_are_kept_apart() {
        let findings = [
            finding("web", "sqli-error-based", "http://127.0.0.1:1/products?category=x"),
            finding("api", "login-not-checked", "GET /api/admin/stats"),
            finding("web", "tech-thing", "http://127.0.0.1:1/"),
        ];
        let sections = [section("web", true), section("api", true), section("fuzz", false)];
        let s = score(&findings, &sections);
        assert_eq!((s.found, s.missed, s.untested), (2, 8, 11), "{:?}", s.lines);
        assert_eq!(s.found + s.missed + s.untested, KEY.len());
        assert!(s.lines[0].ends_with("1 more findings that the key does not list"), "{}", s.lines[0]);
        assert!(s.lines.contains(&"found      SQL injection (by web)".to_string()));
        assert!(s.lines.contains(&"MISSED     Reflected XSS (web or scan)".to_string()));
        assert!(s.lines.contains(&"not tested A parser that crashes on some input: fuzz did not run".to_string()));
    }

    #[test]
    fn every_file_of_the_lab_is_built_in_and_every_key_pattern_compiles() {
        for (path, body) in FILES {
            assert!(!body.is_empty(), "{path}");
        }
        for (_, ways) in KEY {
            for (_, rule, place) in ways.iter() {
                Regex::new(rule).unwrap();
                Regex::new(place).unwrap();
            }
        }
    }
}
