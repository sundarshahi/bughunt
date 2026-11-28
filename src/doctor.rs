//! `bughunt doctor`: what is installed, and how to get the rest.

use crate::tools;
use std::process::Command;

struct Tool {
    name: &'static str,
    version: &'static [&'static str],
    hint: &'static str,
}

const TOOLS: [Tool; 5] = [
    Tool {
        name: "opengrep",
        version: &["--version"],
        hint: "download the binary for your OS from github.com/opengrep/opengrep/releases into ~/.local/bin and check its sha256",
    },
    Tool { name: "uvx", version: &["--version"], hint: "brew install uv   (runs Schemathesis without installing it)" },
    Tool {
        name: "cargo-fuzz",
        version: &["fuzz", "--version"],
        hint: "brew install cargo-fuzz   (Rust targets; also: rustup toolchain install nightly)",
    },
    Tool { name: "go", version: &["version"], hint: "brew install go   (Go fuzzing is built in)" },
    Tool { name: "git", version: &["--version"], hint: "needed to fetch the rules and to scan a branch with --ref" },
];

pub fn run() {
    for t in &TOOLS {
        match tools::which(t.name) {
            Some(path) => {
                let version = tools::capture(Command::new(&path).args(t.version)).unwrap_or_default();
                println!("ok       {:<11} {}", t.name, version.lines().next().unwrap_or(""));
            }
            None => println!("MISSING  {:<11} ->  {}", t.name, t.hint),
        }
    }
    let rules = tools::rules_dir();
    if rules.is_dir() {
        let fetched = tools::capture(Command::new("git").arg("-C").arg(&rules).args(["log", "-1", "--format=%cs"]));
        println!(
            "ok       {:<11} {} (rules as of {})",
            "rules",
            rules.display(),
            fetched.unwrap_or_else(|| "unknown".into())
        );
    } else {
        println!("MISSING  {:<11} ->  fetched on the first scan into {}", "rules", rules.display());
    }
}
