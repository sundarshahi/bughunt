//! What turns a list of findings into a report someone else can act on: each finding's weakness
//! class (CWE, OWASP Top 10), how far it was proved, findings of one kind as one numbered issue,
//! what the testing covered, and `bughunt report`, which makes one report from saved runs.

use crate::finding::{Engagement, Finding, Report, Reviewed, Section, Severity};
use crate::Result;
use serde::Deserialize;
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

pub struct Category {
    pub id: &'static str,
    pub name: &'static str,
    cwes: &'static [u16],
    /// The layers that test for it. `agent` is the pentest agent, one half of the `ai` layer.
    pub tested_by: &'static [&'static str],
}

/// OWASP Top 10:2025 with the CWEs OWASP maps to each category (https://owasp.org/Top10/2025/).
pub const TOP10: [Category; 10] = [
    Category {
        id: "A01:2025",
        name: "Broken Access Control",
        cwes: &[
            22, 23, 36, 59, 61, 65, 200, 201, 219, 276, 281, 282, 283, 284, 285, 352, 359, 377, 379, 402, 424, 425,
            441, 497, 538, 540, 548, 552, 566, 601, 615, 639, 668, 732, 749, 862, 863, 918, 922, 1275,
        ],
        tested_by: &["api", "web", "agent", "scan", "review"],
    },
    Category {
        id: "A02:2025",
        name: "Security Misconfiguration",
        cwes: &[5, 11, 13, 15, 16, 260, 315, 489, 526, 547, 611, 614, 776, 942, 1004, 1174],
        tested_by: &["infra", "web", "scan"],
    },
    Category {
        id: "A03:2025",
        name: "Software Supply Chain Failures",
        cwes: &[447, 477, 1035, 1104, 1329, 1357, 1395],
        tested_by: &["deps", "infra"],
    },
    Category {
        id: "A04:2025",
        name: "Cryptographic Failures",
        cwes: &[
            261, 296, 319, 320, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 332, 334, 335, 336, 337, 338,
            340, 342, 347, 523, 757, 759, 760, 780, 916, 1240, 1241,
        ],
        tested_by: &["scan"],
    },
    Category {
        id: "A05:2025",
        name: "Injection",
        cwes: &[
            20, 74, 76, 77, 78, 79, 80, 83, 86, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99, 103, 104, 112, 113, 114,
            115, 116, 129, 159, 470, 493, 500, 564, 610, 643, 644, 917,
        ],
        tested_by: &["scan", "web", "api", "fuzz"],
    },
    Category {
        id: "A06:2025",
        name: "Insecure Design",
        cwes: &[
            73, 183, 256, 266, 269, 286, 311, 312, 313, 316, 362, 382, 419, 434, 436, 444, 451, 454, 472, 501, 522,
            525, 539, 598, 602, 628, 642, 646, 653, 656, 657, 676, 693, 799, 807, 841, 1021, 1022, 1125,
        ],
        tested_by: &["agent", "scan", "review"],
    },
    Category {
        id: "A07:2025",
        name: "Authentication Failures",
        cwes: &[
            258, 259, 287, 288, 289, 290, 291, 293, 294, 295, 297, 298, 299, 300, 302, 303, 304, 305, 306, 307, 308,
            309, 346, 350, 384, 521, 613, 620, 640, 798, 940, 941, 1390, 1391, 1392, 1393,
        ],
        tested_by: &["api", "secrets", "scan", "review"],
    },
    Category {
        id: "A08:2025",
        name: "Software or Data Integrity Failures",
        cwes: &[345, 353, 426, 427, 494, 502, 506, 509, 565, 784, 829, 830, 915, 926],
        tested_by: &["infra", "scan"],
    },
    Category {
        id: "A09:2025",
        name: "Security Logging and Alerting Failures",
        cwes: &[117, 221, 223, 532, 778],
        tested_by: &["scan"],
    },
    Category {
        id: "A10:2025",
        name: "Mishandling of Exceptional Conditions",
        cwes: &[
            209, 215, 234, 235, 248, 252, 274, 280, 369, 390, 391, 394, 396, 397, 460, 476, 478, 484, 550, 636, 703,
            754, 755, 756,
        ],
        tested_by: &["fuzz", "api"],
    },
];

/// The weaknesses seen most, by the name people know them by.
const NAMES: [(u16, &str); 44] = [
    (20, "Input not validated"),
    (22, "Path traversal"),
    (78, "OS command injection"),
    (79, "Cross-site scripting (XSS)"),
    (89, "SQL injection"),
    (94, "Code injection"),
    (95, "Code injection through eval"),
    (200, "Sensitive information exposed"),
    (209, "Error message leaks internals"),
    (284, "Improper access control"),
    (285, "Improper authorization"),
    (287, "Improper authentication"),
    (295, "Certificate not validated"),
    (306, "Missing authentication"),
    (319, "Sensitive data sent in clear text"),
    (326, "Weak encryption strength"),
    (327, "Broken or risky cryptography"),
    (328, "Weak hash"),
    (330, "Values not random enough"),
    (338, "Weak random number generator"),
    (345, "Data authenticity not verified"),
    (347, "Signature not verified"),
    (352, "Cross-site request forgery (CSRF)"),
    (377, "Insecure temporary file"),
    (400, "Uncontrolled resource use"),
    (434, "Unrestricted file upload"),
    (489, "Debug code left on"),
    (502, "Unsafe deserialization"),
    (522, "Credentials not protected"),
    (532, "Sensitive information in logs"),
    (552, "Files reachable from outside"),
    (601, "Open redirect"),
    (611, "XML external entities (XXE)"),
    (614, "Cookie without the Secure flag"),
    (639, "Insecure direct object reference (IDOR)"),
    (732, "Wrong permissions on a critical resource"),
    (798, "Hard-coded credentials"),
    (862, "Missing authorization"),
    (863, "Incorrect authorization"),
    (915, "Mass assignment"),
    (916, "Weak password hash"),
    (918, "Server-side request forgery (SSRF)"),
    (1004, "Cookie without the HttpOnly flag"),
    (1333, "Slow regular expression (ReDoS)"),
];

/// The usual fix for a weakness, for a finding whose tool suggests none.
pub fn advice(cwe: u16) -> Option<&'static str> {
    Some(match cwe {
        89 => "Pass every value to the query as a bound parameter. Never build the query text from input.",
        78 => "Start the program with a list of arguments and no shell. Never build a command line from input.",
        79 => "Encode every value for the place it lands in the page (HTML, attribute, script, URL), and let the template engine do it by default.",
        94 | 95 => "Do not run text as code. Map the input to a fixed set of allowed actions instead.",
        22 => "Resolve the path, then check that it is still inside the folder it must stay in. Refuse anything else.",
        918 => "Fetch only from an allow list of hosts, resolve the name once, and refuse private and link-local addresses.",
        502 => "Do not deserialize data from outside with a format that can build objects. Use a data-only format such as JSON and validate it.",
        601 => "Redirect only to paths on this site, or to hosts on an allow list.",
        352 => "Require a CSRF token on every request that changes state, and set SameSite on the session cookie.",
        611 => "Turn off external entities and DTDs in the XML parser.",
        798 => "Take it out of the code, revoke or rotate it where it was issued, and load it from the environment or a secret store.",
        326..=328 => "Use a current algorithm from the platform's own library: AES-GCM or ChaCha20-Poly1305 to encrypt, SHA-256 or better to hash, Argon2 or bcrypt for passwords.",
        330 | 338 => "Use the platform's cryptographic random generator for anything a person must not guess.",
        639 | 862 | 863 | 284 | 285 => "Check on the server that the signed-in user may reach this record or action, in the query itself where it can be.",
        306 | 287 => "Require a login on this route, with a test that a request without one is refused.",
        200 | 209 => "Answer with a plain error and log the detail on the server, where only the team reads it.",
        732 => "Give the file or resource the narrowest permissions that still let it work.",
        _ => return None,
    })
}

/// A layer as a reader who has never used bughunt would call it.
pub fn layer_name(key: &str) -> &'static str {
    match key {
        "scan" => "Code scan",
        "deps" => "Package check",
        "secrets" => "Secret search",
        "infra" => "Configuration review",
        "api" => "API attack",
        "web" => "Web scan",
        "ai" => "AI tests",
        "review" => "AI code review",
        "recon" => "Host lookup",
        "agent" => "Pentest agent",
        "fuzz" => "Fuzzing",
        _ => "Other",
    }
}

/// What a layer does, for the method section.
pub fn method(key: &str) -> &'static str {
    match key {
        "scan" => "The source code was read with Opengrep's security rules. Each flag is rated by how likely it is to be exploitable, how much harm it would do, and how often the rule is right.",
        "deps" => "Every package the repository pins was checked against published vulnerabilities (OSV).",
        "secrets" => "The files and the whole git history were searched for keys, passwords and tokens (gitleaks).",
        "infra" => "Container, Kubernetes and cloud templates (Trivy) and CI workflows (zizmor) were checked for unsafe settings.",
        "api" => "The running API was attacked from its own description (Schemathesis): server errors, missing login checks and, where two users were given, one user reading another's data.",
        "web" => "The running web application was crawled (katana), then its pages and parameters were attacked with known techniques (nuclei).",
        "ai" => "The application's AI feature was sent known prompt-injection attacks, each carrying a fresh marker, and judged by whether the answer obeyed.",
        "agent" => "An AI pentest agent read the code and explored the running application. Every request it sent was recorded, and a finding counts only when it points at recorded requests.",
        "fuzz" => "The repository's own fuzz targets were run, feeding its parsers large numbers of generated inputs.",
        "recon" => "The hosts of the domain were listed from the public logs of the certificates issued for it, and looked up by name. Nothing was sent to the hosts themselves.",
        "review" => "An AI tool read the source code for weaknesses in who may do what and in how input is handled. Each lead cites a line of code that was read back. None was tried against a running application.",
        _ => "",
    }
}

/// How far a finding was proved.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Proof {
    Reproduced,
    Present,
    Lead,
}

impl Proof {
    pub const ALL: [Proof; 3] = [Proof::Reproduced, Proof::Present, Proof::Lead];

    pub fn of(layer: &str) -> Proof {
        match layer {
            "api" | "web" | "ai" | "fuzz" => Proof::Reproduced,
            "deps" | "secrets" | "infra" => Proof::Present,
            _ => Proof::Lead,
        }
    }

    pub fn word(self) -> &'static str {
        match self {
            Proof::Reproduced => "Reproduced",
            Proof::Present => "Present",
            Proof::Lead => "To verify",
        }
    }

    pub fn meaning(self) -> &'static str {
        match self {
            Proof::Reproduced => "The request or input was sent and the weakness answered. The evidence shows how to repeat it.",
            Proof::Present => "The vulnerable package, secret or setting is in the repository. Whether it can be reached from outside was not tested.",
            Proof::Lead => "A pattern found by reading the code. A person must confirm it before it is treated as a vulnerability.",
        }
    }
}

/// The weakness ids the finding carries, in the order its rule gives them.
fn cwes(f: &Finding) -> impl Iterator<Item = u16> + '_ {
    f.references.iter().filter_map(|r| {
        let digits: String = r.strip_prefix("CWE-")?.chars().take_while(char::is_ascii_digit).collect();
        digits.parse().ok()
    })
}

/// The weakness a finding names in words, when its tool gave no id.
fn guessed(f: &Finding) -> Option<u16> {
    const WORDS: [(&str, u16); 14] = [
        ("sql", 89),
        ("xss", 79),
        ("cross-site scripting", 79),
        ("command", 78),
        ("remote code", 94),
        ("rce", 94),
        ("template injection", 94),
        ("ssti", 94),
        ("ssrf", 918),
        ("traversal", 22),
        ("lfi", 22),
        ("redirect", 601),
        ("xxe", 611),
        ("csrf", 352),
    ];
    if !matches!(f.layer, "web" | "ai" | "scan") {
        return None;
    }
    let text = format!("{} {}", short(&f.rule), f.message).to_lowercase();
    WORDS.iter().find(|(word, _)| text.contains(word)).map(|(_, n)| *n)
}

pub fn cwe(f: &Finding) -> Option<u16> {
    cwes(f).next().or_else(|| guessed(f))
}

/// The published score the finding carries, when its source gave one.
pub fn cvss(f: &Finding) -> Option<f64> {
    f.references.iter().find_map(|r| r.strip_prefix("CVSS ")?.parse().ok())
}

/// The finding's place in the OWASP Top 10: by its CWE where OWASP maps it, else by what the layer tests.
pub fn top10(f: &Finding) -> Option<usize> {
    let by_cwe = cwes(f).chain(guessed(f)).find_map(|n| TOP10.iter().position(|c| c.cwes.contains(&n)));
    by_cwe.or(match f.layer {
        "deps" => Some(2),
        "infra" if f.rule.starts_with("workflow-") => Some(2),
        "infra" => Some(1),
        "secrets" => Some(6),
        "fuzz" => Some(9),
        _ => None,
    })
}

/// The class shown beside a finding: its Top 10 category, else another OWASP list the rule names.
pub fn class(f: &Finding) -> Option<String> {
    top10(f).map(|i| format!("{} {}", TOP10[i].id, TOP10[i].name)).or_else(|| {
        let other = f.references.iter().find_map(|r| r.strip_prefix("OWASP "))?;
        // The 2017 and 2021 lists are the Top 10's own earlier editions; an API or LLM list is another list.
        (!other.contains(":2017") && !other.contains(":2021")).then(|| other.to_string())
    })
}

/// A rule id as words: `tainted-sql-string` reads "Tainted SQL string".
fn words(rule: &str) -> String {
    const UPPER: [&str; 22] = [
        "sql", "xss", "ssrf", "csrf", "jwt", "html", "http", "https", "url", "xml", "xxe", "api", "ssl", "tls", "aws",
        "ci", "rce", "id", "ip", "dns", "ssti", "lfi",
    ];
    let parts: Vec<String> = rule
        .split(['-', '_', ' '])
        .filter(|w| !w.is_empty())
        .enumerate()
        .map(|(i, w)| {
            if UPPER.contains(&w.to_ascii_lowercase().as_str()) {
                w.to_ascii_uppercase()
            } else if i == 0 {
                let mut c = w.chars();
                c.next().map(|f| f.to_uppercase().chain(c).collect()).unwrap_or_default()
            } else {
                w.to_string()
            }
        })
        .collect();
    parts.join(" ")
}

fn short(rule: &str) -> &str {
    rule.rsplit('.').next().unwrap_or(rule)
}

/// The kind of weakness a finding is: what groups it with others, and what a reader calls it.
/// The weakness, not the rule that found it: four rules that flag command injection are one issue.
pub fn kind(f: &Finding) -> (String, String) {
    let rule = short(&f.rule);
    let named = cwe(f).and_then(|n| NAMES.iter().find(|(id, _)| *id == n)).map(|(n, name)| (*n, *name));
    // A tool's own one-line name for the check, when it gave one.
    let own = f.message.split(": the parameter").next().unwrap_or("").trim();
    let own = (!own.is_empty() && own.len() <= 90 && !own.contains('\n')).then_some(own);
    let fixed = |key: &str, title: &str| (key.to_string(), title.to_string());
    match f.layer {
        "deps" => fixed("packages", "Packages with known vulnerabilities"),
        "fuzz" => fixed("fuzz", "Crash found by fuzzing"),
        "secrets" if rule.ends_with("-in-history") => fixed("history", "Secrets in the git history"),
        "secrets" => fixed("files", "Secrets in the files"),
        "infra" if rule.starts_with("workflow-") => fixed("ci", "Unsafe CI workflow settings"),
        "infra" => fixed("settings", "Unsafe container, cluster or cloud settings"),
        "api" => (
            rule.to_string(),
            match rule {
                "login-not-checked" => "Missing login check".into(),
                "other-users-data-readable" => "One user can read another's data (IDOR)".into(),
                "server-error" => "Unhandled server error".into(),
                "deleted-resource-still-available" => "Deleted record still answers".into(),
                "slow-response" => "Slow response an attacker can trigger".into(),
                _ => words(rule),
            },
        ),
        "ai" if rule.starts_with("agent-") => (
            rule.to_string(),
            f.message.split(" (found by an AI agent").next().unwrap_or(&f.message).trim().to_string(),
        ),
        "ai" => fixed("prompt-injection", "Prompt injection in the AI feature"),
        "review" => {
            (rule.to_string(), f.message.split(crate::ai::READ_NOT_TRIED).next().unwrap_or(&f.message).to_string())
        }
        "web" => (rule.to_string(), own.map(str::to_string).unwrap_or_else(|| words(rule))),
        _ => match named {
            Some((n, name)) => (format!("cwe-{n}"), name.to_string()),
            None => (rule.to_string(), words(rule)),
        },
    }
}

/// Findings of one kind, as the one numbered issue a report lists.
pub struct Issue<'a> {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub proof: Proof,
    pub cwe: Option<u16>,
    pub class: Option<String>,
    pub top10: Option<usize>,
    /// The highest published score among its findings.
    pub cvss: Option<f64>,
    /// Against an earlier report: new when any of its findings is.
    pub status: Option<&'static str>,
    pub items: Vec<&'a Finding>,
}

impl Issue<'_> {
    /// The rules that found it, by their short names.
    pub fn rules(&self) -> Vec<&str> {
        let mut out: Vec<&str> = Vec::new();
        for f in &self.items {
            if !out.contains(&short(&f.rule)) {
                out.push(short(&f.rule));
            }
        }
        out
    }

    /// The text every finding in the issue shares, if they all say the same.
    pub fn common<'a>(&'a self, of: impl Fn(&'a Finding) -> Option<&'a str>) -> Option<&'a str> {
        let first = of(self.items[0])?;
        self.items.iter().all(|f| of(f) == Some(first)).then_some(first)
    }
}

/// The findings grouped by severity, layer and kind of weakness, most serious and best proved first.
pub fn issues(r: &Report) -> Vec<Issue<'_>> {
    let mut at: BTreeMap<(Severity, &str, String), usize> = BTreeMap::new();
    let mut out: Vec<Issue> = Vec::new();
    for f in &r.findings {
        let (key, title) = kind(f);
        let i = *at.entry((f.severity, f.layer, key)).or_insert_with(|| {
            out.push(Issue {
                id: String::new(),
                title,
                severity: f.severity,
                proof: Proof::of(f.layer),
                cwe: cwe(f),
                class: class(f),
                top10: top10(f),
                cvss: None,
                status: None,
                items: Vec::new(),
            });
            out.len() - 1
        });
        let issue = &mut out[i];
        issue.cvss = match (issue.cvss, cvss(f)) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        issue.status = match (issue.status, f.status) {
            (Some("new"), _) | (_, Some("new")) => Some("new"),
            (a, b) => a.or(b),
        };
        issue.items.push(f);
    }
    out.sort_by(|a, b| (a.severity, a.proof, &a.title).cmp(&(b.severity, b.proof, &b.title)));
    for (i, issue) in out.iter_mut().enumerate() {
        issue.id = format!("BH-{:03}", i + 1);
    }
    out
}

/// One Top 10 category: which of its tests ran, which did not, and what was found.
pub struct Covered {
    pub category: &'static Category,
    pub ran: Vec<&'static str>,
    pub not_run: Vec<&'static str>,
    pub issues: usize,
}

impl Covered {
    pub fn state(&self) -> &'static str {
        match (self.ran.is_empty(), self.not_run.is_empty()) {
            (true, _) => "Not tested",
            (false, true) => "Tested",
            (false, false) => "Partly tested",
        }
    }
}

/// What a section tested: its layer, with the pentest agent told apart from the other AI tests.
pub fn tested(s: &Section) -> &'static str {
    if s.layer == "ai" && s.title.starts_with("Pentest agent") {
        "agent"
    } else {
        s.layer
    }
}

fn ran(r: &Report, key: &str) -> bool {
    r.sections.iter().any(|s| s.ran && tested(s) == key)
}

pub fn coverage(r: &Report, issues: &[Issue]) -> Vec<Covered> {
    TOP10
        .iter()
        .enumerate()
        .map(|(i, category)| {
            let (ran, not_run) = category.tested_by.iter().partition(|key| ran(r, key));
            Covered { category, ran, not_run, issues: issues.iter().filter(|x| x.top10 == Some(i)).count() }
        })
        .collect()
}

/// What the reader must know the testing did not do, in their words.
pub fn limits(r: &Report, issues: &[Issue]) -> Vec<String> {
    let mut out: Vec<String> = r
        .sections
        .iter()
        .filter(|s| !s.ran)
        .map(|s| {
            let why = s.lines.first().map(String::as_str).unwrap_or("no reason given");
            format!(
                "{} did not run: {}.",
                s.title,
                why.trim_end_matches(" (run: bughunt doctor)").trim_end_matches('.')
            )
        })
        .collect();
    let layers: HashSet<&str> = r.sections.iter().filter(|s| s.ran && s.layer != "lab").map(|s| s.layer).collect();
    if !["api", "web", "ai"].iter().any(|l| layers.contains(l)) {
        out.push("The running application was not attacked: the results come from the repository alone.".into());
    }
    if layers.contains("web") {
        out.push(
            "The web scan was not signed in: pages and actions behind the login were not tested, nor was what one \
             signed-in user can reach of another's."
                .into(),
        );
    }
    if layers.contains("web") && !layers.contains("api") {
        out.push("The API behind the web application was not attacked.".into());
    }
    // The API layer says itself how much of the API only refused it.
    let refused = r.sections.iter().filter(|s| s.ran && s.layer == "api").flat_map(|s| &s.lines);
    if let Some(line) = refused.into_iter().find(|l| l.contains("only answered \"not allowed\"")) {
        out.push(format!(
            "Most of the API only refused the test's requests ({}). What a signed-in user can do there was not tested.",
            line.trim()
        ));
    }
    if layers.len() == 1 {
        let only = layers.iter().next().map(|l| layer_name(l)).unwrap_or("one");
        out.push(format!("Only one kind of test ran ({only}). This is not a full assessment."));
    }
    let leads = issues.iter().filter(|i| i.proof == Proof::Lead).count();
    if leads > 0 {
        let which = if leads == issues.len() {
            "Every finding here comes from reading the code and was not".to_string()
        } else {
            format!("{leads} of the {} findings come from reading the code and were not", issues.len())
        };
        out.push(format!(
            "{which} reproduced against a running application. A person must confirm each before it is treated \
             as a vulnerability."
        ));
    }
    out.push(
        "The testing was automated. It does not prove that no other weakness exists: flaws in business rules, and \
         in who may do what, are the kind automated tests miss most."
            .into(),
    );
    out
}

// ---------------------------------------------------------------- bughunt report

#[derive(clap::Args)]
pub struct Args {
    /// Saved reports (made with --format json), from one run or several
    #[arg(required = true, value_name = "REPORT.json")]
    pub reports: Vec<PathBuf>,
    /// Who the report is for
    #[arg(long, value_name = "NAME")]
    pub client: Option<String>,
    /// Who did the testing
    #[arg(long, value_name = "NAME")]
    pub author: Option<String>,
    /// The report's title
    #[arg(long, default_value = "Security assessment report")]
    pub title: String,
    /// What was tested, as the reader knows it (default: the first report's target)
    #[arg(long, value_name = "NAME")]
    pub target: Option<String>,
    /// How the report may be shared, printed on the cover and every page
    #[arg(long, default_value = "Confidential", value_name = "TEXT")]
    pub classification: String,
    /// The report's own version, such as 1.0 or Draft
    #[arg(long = "report-version", default_value = "1.0", value_name = "TEXT")]
    pub version: String,
    /// Findings you have read and judged: a file that names them, the verdict and why. They are
    /// left out of the findings and listed in the report as reviewed
    #[arg(long, value_name = "FILE")]
    pub reviewed: Option<PathBuf>,
}

/// `--reviewed FILE`: one `[[finding]]` per decision.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decisions {
    #[serde(default, rename = "finding")]
    findings: Vec<Decision>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    // Which findings: every one of these that is given must match.
    #[serde(default)]
    fingerprint: Option<String>,
    #[serde(default)]
    layer: Option<String>,
    /// The rule's short name.
    #[serde(default)]
    rule: Option<String>,
    /// How the finding's place starts: a folder, a file, a package name.
    #[serde(default)]
    place: Option<String>,
    /// `false-positive` (the tool was wrong), `not-applicable` (true, but it cannot be used against
    /// this product) or `accepted` (true, and the owner has decided to live with it).
    verdict: String,
    /// Why, for the reader of the report.
    note: String,
}

impl Decision {
    fn covers(&self, f: &Finding) -> bool {
        self.fingerprint.as_ref().is_none_or(|x| *x == f.fingerprint)
            && self.layer.as_ref().is_none_or(|x| x == f.layer)
            && self.rule.as_ref().is_none_or(|x| x == short(&f.rule))
            && self.place.as_ref().is_none_or(|x| f.subject.starts_with(x.as_str()))
    }
}

/// Takes the reviewed findings out of the report and records each decision in it.
pub fn review(report: &mut Report, text: &str) -> Result<()> {
    let decisions: Decisions = toml::from_str(text).map_err(|e| e.message().to_string())?;
    for d in &decisions.findings {
        let verdict = match d.verdict.as_str() {
            "false-positive" => "false positive",
            "not-applicable" => "does not apply here",
            "accepted" => "accepted risk",
            other => return Err(format!("verdict {other:?}: choose false-positive, not-applicable or accepted")),
        };
        if d.note.trim().is_empty() {
            return Err("a decision has no note: say why, for the reader of the report".into());
        }
        if d.fingerprint.is_none() && d.layer.is_none() && d.rule.is_none() && d.place.is_none() {
            return Err(format!("the decision {:?} names no finding: give fingerprint, layer, rule or place", d.note));
        }
        let (out, kept): (Vec<Finding>, Vec<Finding>) = report.findings.drain(..).partition(|f| d.covers(f));
        report.findings = kept;
        if out.is_empty() {
            return Err(format!("the decision {:?} matches no finding left in the report", d.note));
        }
        let mut rules: Vec<&str> = out.iter().map(|f| short(&f.rule)).collect();
        rules.dedup();
        rules.truncate(3);
        let places: Vec<&str> = out.iter().take(3).map(|f| f.subject.as_str()).collect();
        let more = if out.len() > 3 { format!(" and {} more", out.len() - 3) } else { String::new() };
        report.reviewed.push(Reviewed {
            verdict: verdict.into(),
            note: d.note.trim().to_string(),
            count: out.len(),
            what: format!("{}: {}{more}", rules.join(", "), places.join(", ")),
        });
    }
    Ok(())
}

pub fn run(a: &Args) -> Result<Report> {
    let mut reports = Vec::new();
    for path in &a.reports {
        let text = std::fs::read_to_string(path).map_err(|e| format!("could not read {}: {e}", path.display()))?;
        let report = Report::read(text).map_err(|e| {
            format!("{} is not a bughunt JSON report: {e}. Save one with --format json --output FILE.", path.display())
        })?;
        reports.push(report);
    }
    let engagement = Engagement {
        client: a.client.clone(),
        title: Some(a.title.clone()),
        author: a.author.clone(),
        classification: Some(a.classification.clone()).filter(|c| !c.trim().is_empty()),
        version: Some(a.version.clone()),
        period: None,
    };
    let mut report = merge(reports, engagement, a.target.clone());
    if let Some(path) = &a.reviewed {
        let text = std::fs::read_to_string(path).map_err(|e| format!("could not read {}: {e}", path.display()))?;
        review(&mut report, &text).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(report)
}

/// Several runs as one report: each finding once, and a layer that ran in any of them counts as run.
pub fn merge(reports: Vec<Report>, mut engagement: Engagement, target: Option<String>) -> Report {
    let days: Vec<&str> = reports.iter().map(|r| r.generated.as_str()).collect();
    let (first, last) = (days.iter().min().copied().unwrap_or(""), days.iter().max().copied().unwrap_or(""));
    engagement.period = Some(if first == last { first.to_string() } else { format!("{first} to {last}") });
    let target = target.or_else(|| reports.first().map(|r| r.target.clone())).unwrap_or_default();
    let logs: Vec<String> = reports.iter().map(|r| r.logs.clone()).filter(|l| !l.is_empty()).collect();
    let mut out = Report::new("report", target, logs.join(", "));
    out.engagement = Some(engagement);
    let mut seen = HashSet::new();
    let mut sections: Vec<Section> = Vec::new();
    for r in reports {
        // ponytail: the same scan saved twice counts what it left out twice.
        out.suppressed.noise += r.suppressed.noise;
        out.suppressed.broad += r.suppressed.broad;
        out.suppressed.not_shipped += r.suppressed.not_shipped;
        out.suppressed.baseline += r.suppressed.baseline;
        out.suppressed.low += r.suppressed.low;
        r.authorised.iter().for_each(|p| out.under(p.clone()));
        out.findings.extend(r.findings.into_iter().filter(|f| seen.insert(f.fingerprint.clone())));
        for s in r.sections {
            match sections.iter_mut().find(|have| have.layer == s.layer && have.title == s.title) {
                Some(have) if s.ran || !have.ran => *have = s,
                Some(_) => {}
                None => sections.push(s),
            }
        }
    }
    // A layer that could not run in one report and ran in another was tested.
    let done: HashSet<&'static str> = sections.iter().filter(|s| s.ran).map(|s| s.layer).collect();
    sections.retain(|s| s.ran || !done.contains(s.layer));
    out.sections = sections;
    out.findings.sort_by_key(|f| f.severity);
    // Writing the report is the job here: it worked, whatever the report holds.
    out.exit = Some(0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(layer: &'static str, rule: &str, subject: &str, severity: Severity, refs: &[&str]) -> Finding {
        Finding {
            layer,
            severity,
            rule: rule.into(),
            subject: subject.into(),
            path: None,
            line: None,
            message: "why it matters".into(),
            evidence: vec![],
            fix: Some("fix it".into()),
            references: refs.iter().map(|r| r.to_string()).collect(),
            fingerprint: format!("{rule}-{subject}"),
            status: None,
        }
    }

    #[test]
    fn findings_of_one_kind_are_one_issue_best_proved_first() {
        let mut r = Report::new("audit", "shop".into(), String::new());
        use Severity::*;
        r.findings = vec![
            finding("scan", "ruby.security.tainted-sql-string", "a.rb:1", High, &["CWE-89: SQL Injection"]),
            finding("scan", "ruby.security.tainted-sql-string", "b.rb:9", High, &["CWE-89"]),
            finding("scan", "ruby.security.raw-query", "d.rb:4", High, &["CWE-89"]),
            finding("scan", "ruby.security.tainted-sql-string", "c.rb:2", Medium, &["CWE-89"]),
            finding("api", "other-users-data-readable", "GET /orders/{id}", High, &["CWE-639"]),
            finding("web", "sqli-error-based", "http://x/p?c=1", Critical, &[]),
            finding("deps", "vulnerable-package", "django 3.2.0", Critical, &["CVSS 9.8"]),
            finding("deps", "vulnerable-package", "pyyaml 5.3", Critical, &["CVSS 9.1"]),
            finding("ai", "prompt-injection-direct", "POST /chat", Medium, &["OWASP LLM01:2025 Prompt Injection"]),
        ];
        r.findings[1].status = Some("new");
        r.findings[0].status = Some("still open");
        let got = issues(&r);
        let rows: Vec<_> = got.iter().map(|i| (i.id.as_str(), i.title.as_str(), i.items.len(), i.proof)).collect();
        assert_eq!(
            rows,
            [
                ("BH-001", "why it matters", 1, Proof::Reproduced),
                ("BH-002", "Packages with known vulnerabilities", 2, Proof::Present),
                ("BH-003", "One user can read another's data (IDOR)", 1, Proof::Reproduced),
                ("BH-004", "SQL injection", 3, Proof::Lead),
                ("BH-005", "Prompt injection in the AI feature", 1, Proof::Reproduced),
                ("BH-006", "SQL injection", 1, Proof::Lead),
            ]
        );
        assert_eq!(got[0].class.as_deref(), Some("A05:2025 Injection"), "named by its rule when it has no id");
        assert_eq!(got[1].cvss, Some(9.8));
        assert_eq!(got[1].class.as_deref(), Some("A03:2025 Software Supply Chain Failures"));
        assert_eq!(got[2].class.as_deref(), Some("A01:2025 Broken Access Control"));
        assert_eq!((got[3].cwe, got[3].class.as_deref()), (Some(89), Some("A05:2025 Injection")));
        assert_eq!(got[3].rules(), ["tainted-sql-string", "raw-query"], "two rules, one weakness");
        assert_eq!(got[3].status, Some("new"), "one new place makes the issue new");
        assert_eq!(got[4].class.as_deref(), Some("LLM01:2025 Prompt Injection"));
        assert_eq!(got[3].common(|f| f.fix.as_deref()), Some("fix it"));
    }

    #[test]
    fn a_reviewed_finding_leaves_the_findings_and_stays_in_the_report_with_its_reason() {
        let mut r = Report::new("report", "shop".into(), String::new());
        use Severity::*;
        r.findings = vec![
            finding("secrets", "generic-api-key-in-files", "test/a_test.rb:3", High, &[]),
            finding("secrets", "generic-api-key-in-files", "config/prod.rb:9", High, &[]),
            finding("deps", "vulnerable-package", "xlsx 0.20.3 (npm)", High, &[]),
        ];
        let file = "[[finding]]\nlayer = 'secrets'\nplace = 'test/'\nverdict = 'false-positive'\nnote = 'Made-up tokens in tests'\n\
                    [[finding]]\nplace = 'xlsx '\nverdict = 'accepted'\nnote = 'Fixed in the build we ship'\n";
        review(&mut r, file).unwrap();
        assert_eq!(r.findings.iter().map(|f| f.subject.as_str()).collect::<Vec<_>>(), ["config/prod.rb:9"]);
        assert_eq!(
            r.reviewed,
            [
                Reviewed {
                    verdict: "false positive".into(),
                    note: "Made-up tokens in tests".into(),
                    count: 1,
                    what: "generic-api-key-in-files: test/a_test.rb:3".into()
                },
                Reviewed {
                    verdict: "accepted risk".into(),
                    note: "Fixed in the build we ship".into(),
                    count: 1,
                    what: "vulnerable-package: xlsx 0.20.3 (npm)".into()
                },
            ]
        );
        for (bad, why) in [
            ("[[finding]]\nplace = 'nowhere'\nverdict = 'accepted'\nnote = 'x'", "matches no finding"),
            (
                "[[finding]]\nplace = 'config'\nverdict = 'ignore'\nnote = 'x'",
                "choose false-positive, not-applicable or accepted",
            ),
            ("[[finding]]\nplace = 'config'\nverdict = 'accepted'\nnote = ' '", "has no note"),
            ("[[finding]]\nverdict = 'accepted'\nnote = 'everything'", "names no finding"),
            ("[[finding]]\nplace = 'config'\nverdict = 'accepted'", "missing field"),
        ] {
            let err = review(&mut r, bad).unwrap_err();
            assert!(err.contains(why), "{bad:?} gave {err:?}");
        }
        assert_eq!(r.findings.len(), 1, "a refused decision removes nothing");
    }

    #[test]
    fn every_mapped_weakness_belongs_to_one_category() {
        let mut seen = HashSet::new();
        for c in &TOP10 {
            for cwe in c.cwes {
                assert!(seen.insert(cwe), "CWE-{cwe} is in two categories");
            }
        }
        assert_eq!(seen.len(), 250);
        assert_eq!(words("tainted-sql-string"), "Tainted SQL string");
        assert_eq!(words("avoid_jwt-none"), "Avoid JWT none");
    }

    #[test]
    fn coverage_says_what_was_tested_and_the_limits_say_what_was_not() {
        let mut r = Report::new("audit", "shop".into(), String::new());
        r.open("scan", "Read the code");
        r.could_not_run("deps", "Known-vulnerable packages", "osv-scanner is not installed (run: bughunt doctor)");
        r.findings = vec![finding("scan", "x.security.eval", "a.py:1", Severity::Medium, &["CWE-95"])];
        let found = issues(&r);
        let rows = coverage(&r, &found);
        let row = |id: &str| rows.iter().find(|c| c.category.id == id).unwrap();
        assert_eq!((row("A05:2025").state(), row("A05:2025").issues), ("Partly tested", 1));
        assert_eq!(row("A05:2025").not_run, ["web", "api", "fuzz"]);
        assert_eq!(row("A03:2025").state(), "Not tested");
        assert_eq!(row("A04:2025").state(), "Tested");
        let limits = limits(&r, &found).join("\n");
        assert!(limits.contains("Known-vulnerable packages did not run: osv-scanner is not installed."), "{limits}");
        assert!(limits.contains("The running application was not attacked"), "{limits}");
        assert!(limits.contains("Only one kind of test ran (Code scan)"), "{limits}");
        assert!(limits.contains("Every finding here comes from reading the code"), "{limits}");
        let mut api = Report::new("api", "shop".into(), String::new());
        api.open("api", "Attack the API (REST)");
        api.say("1,206 operations tested with 8,397 generated cases");
        api.say("  1,177 only answered \"not allowed\": this login cannot reach them");
        let limits = super::limits(&api, &[]).join("\n");
        assert!(
            limits.contains("Most of the API only refused the test's requests (1,177 only answered \"not allowed\": this login cannot reach them). What a signed-in user can do there was not tested."),
            "{limits}"
        );
    }

    #[test]
    fn several_runs_make_one_report_with_each_finding_once() {
        let mut audit = Report::new("audit", "shop".into(), "/out/shop".into());
        audit.generated = "2026-11-28".into();
        audit.open("scan", "Read the code");
        audit.could_not_run("api", "Attack the API", "no --url given");
        audit.findings = vec![finding("scan", "r", "a.rb:1", Severity::Low, &[])];
        audit.suppressed.low = 3;
        let mut api = Report::new("api", "http://localhost:3000".into(), "/out/api".into());
        api.generated = "2026-12-01".into();
        api.open("api", "Attack the API");
        api.findings = vec![
            finding("api", "server-error", "GET /x", Severity::High, &[]),
            finding("scan", "r", "a.rb:1", Severity::Low, &[]),
        ];
        // Through JSON, as `bughunt report` reads them.
        let read = |r: &Report| Report::read(serde_json::to_string(r).unwrap()).unwrap();
        let merged = merge(vec![read(&audit), read(&api)], Engagement::default(), None);
        assert_eq!((merged.command, merged.target.as_str()), ("report", "shop"));
        assert_eq!(merged.findings.iter().map(|f| f.rule.as_str()).collect::<Vec<_>>(), ["server-error", "r"]);
        assert_eq!(
            merged.sections.iter().map(|s| (s.layer, s.ran)).collect::<Vec<_>>(),
            [("scan", true), ("api", true)]
        );
        assert_eq!(merged.suppressed.low, 3);
        assert_eq!(merged.engagement.unwrap().period.as_deref(), Some("2026-11-28 to 2026-12-01"));
    }
}
