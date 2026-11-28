//! `bughunt doctor`: what is installed, and how to get the rest.

use crate::tools;
use std::process::Command;

struct Tool {
    name: &'static str,
    version: &'static [&'static str],
    hint: &'static str,
}

const TOOLS: [Tool; 20] = [
    Tool {
        name: "git",
        version: &["--version"],
        hint: "needed to fetch rules and templates, and to scan a branch with --ref",
    },
    Tool {
        name: "opengrep",
        version: &["--version"],
        hint: "scan: curl -fsSL https://raw.githubusercontent.com/opengrep/opengrep/main/install.sh | bash",
    },
    Tool {
        name: "osv-scanner",
        version: &["--version"],
        hint: "deps: go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest",
    },
    Tool {
        name: "gitleaks",
        version: &["version"],
        hint: "secrets: go install github.com/zricethezav/gitleaks/v8@latest, or brew install gitleaks",
    },
    Tool {
        name: "trivy",
        version: &["--version"],
        hint: "infra: see trivy.dev for your system, or brew install trivy",
    },
    Tool {
        name: "uvx",
        version: &["--version"],
        hint: "api and infra (CI workflows): install uv; it runs Schemathesis and zizmor without installing them",
    },
    Tool {
        name: "katana",
        version: &["-version"],
        hint: "web: go install github.com/projectdiscovery/katana/cmd/katana@latest",
    },
    Tool {
        name: "nuclei",
        version: &["-version"],
        hint: "web: go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
    },
    Tool {
        name: "cargo-fuzz",
        version: &["fuzz", "--version"],
        hint: "fuzz, Rust: cargo install cargo-fuzz, and rustup toolchain install nightly",
    },
    Tool { name: "go", version: &["version"], hint: "fuzz, Go: install Go; fuzzing is built in" },
    Tool {
        name: "python3",
        version: &["--version"],
        hint: "fuzz, Python: install Python 3, then pip install atheris; also runs the lab",
    },
    Tool {
        name: "node",
        version: &["--version"],
        hint: "fuzz, JavaScript: install Node, then npm install --save-dev @jazzer.js/core in the repo",
    },
    Tool {
        name: "ruby",
        version: &["--version"],
        hint: "fuzz, Ruby: install Ruby, then gem install ruzzy (built with clang)",
    },
    Tool { name: "javac", version: &["--version"], hint: "fuzz, Java: install a JDK" },
    Tool {
        name: "jazzer",
        version: &["--version"],
        hint: "fuzz, Java: download it from github.com/CodeIntelligenceTesting/jazzer/releases and put it on PATH",
    },
    Tool {
        name: "clang",
        version: &["--version"],
        hint: "fuzz, C and C++: install LLVM's clang (Apple's has no libFuzzer)",
    },
    Tool { name: "php", version: &["--version"], hint: "fuzz, PHP: install PHP" },
    Tool {
        name: "php-fuzzer",
        version: &["--version"],
        hint: "fuzz, PHP: put php-fuzzer on PATH, or point BUGHUNT_PHP_FUZZER at php-fuzzer.phar",
    },
    Tool { name: "afl-fuzz", version: &["-h"], hint: "fuzz, AFL++ (through your own command): install afl++" },
    Tool {
        name: "claude",
        version: &["--version"],
        hint: "ai: any one of claude, codex, gemini or copilot, signed in",
    },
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
