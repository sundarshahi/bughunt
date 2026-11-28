use bughunt::{ai, api, audit, deps, doctor, fuzz, infra, lab, output, scan, secrets, tools, web, Ctx, Format};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "bughunt",
    version,
    about = "Find bugs in any product three ways: read the code, attack the running API, fuzz the parsers",
    after_help = "Exit status: 0 nothing found, 1 findings, 2 could not run (in whole or in part)."
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
    /// How the report is written
    #[arg(long, global = true, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Write the report to this file instead of the terminal
    #[arg(long, global = true, value_name = "FILE")]
    output: Option<PathBuf>,
    /// Where logs and raw tool output go (default: ~/.cache/bughunt/out), never into the repo
    #[arg(long, global = true, env = "BUGHUNT_OUT", value_name = "DIR")]
    out_dir: Option<PathBuf>,
    /// Settings file (default: bughunt.toml in the repo, when there is one)
    #[arg(long, global = true, value_name = "FILE")]
    config: Option<PathBuf>,
    /// A retest: an earlier JSON report. Findings are marked new or still open, and what it had
    /// that this run did not find is listed as fixed
    #[arg(long, global = true, value_name = "REPORT.json")]
    compare: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Cmd {
    /// What is installed, and how to get the rest
    Doctor,
    /// The pentest lab: a shop that is vulnerable on purpose, attacked by every layer and scored
    Lab(lab::Args),
    /// Every layer that can run on this repo, as one report
    Audit(audit::Args),
    /// Read the code (Opengrep, 30+ languages) and list what is worth a person's time
    Scan(scan::Args),
    /// Find the packages a repo uses that have published vulnerabilities (osv-scanner)
    Deps(deps::Args),
    /// Find leaked keys, passwords and tokens, in the files and the whole git history (gitleaks)
    Secrets(secrets::Args),
    /// Check containers, Kubernetes, cloud templates (trivy) and CI workflows (zizmor)
    Infra(infra::Args),
    /// Attack a running API (Schemathesis): server errors and missing login checks
    Api(api::Args),
    /// Scan a running web app: crawl it, then attack its pages and parameters (katana, nuclei)
    Web(web::Args),
    /// Test an app's AI features for prompt injection, and run a pentest agent on your own AI tool
    Ai(ai::Args),
    /// Send one request for a pentest agent: only inside `bughunt ai`, only to the app under test
    #[command(hide = true)]
    Probe(ai::ProbeArgs),
    /// Run the repo's own fuzz targets (Rust, Go, Python, JavaScript, Ruby, Java, C/C++, PHP)
    Fuzz(fuzz::Args),
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    tools::extend_path();
    let token = std::env::var(bughunt::TOKEN_ENV).ok();
    std::env::remove_var(bughunt::TOKEN_ENV);
    let ctx = Ctx { out_dir: cli.out_dir.unwrap_or_else(tools::default_out_dir), config: cli.config, token };
    let report = match cli.cmd {
        Cmd::Probe(p) => {
            // Its answer goes back to the agent as plain text, not as a report.
            return match ai::probe(&p) {
                Ok(text) => {
                    print!("{text}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("bughunt probe: {e}");
                    ExitCode::from(2)
                }
            };
        }
        Cmd::Ai(a) => ai::run(&a, &ctx),
        Cmd::Doctor => {
            doctor::run();
            return ExitCode::SUCCESS;
        }
        Cmd::Lab(a) => lab::run(&a, &ctx),
        Cmd::Audit(a) => audit::run(&a, &ctx),
        Cmd::Scan(a) => scan::run(&a, &ctx),
        Cmd::Deps(a) => deps::run(&a, &ctx),
        Cmd::Secrets(a) => secrets::run(&a, &ctx),
        Cmd::Infra(a) => infra::run(&a, &ctx),
        Cmd::Api(a) => api::run(&a, &ctx),
        Cmd::Web(a) => web::run(&a, &ctx),
        Cmd::Fuzz(a) => fuzz::run(&a, &ctx),
    };
    let mut report = match report {
        Ok(r) => r,
        Err(e) => {
            eprintln!("bughunt: {e}");
            return ExitCode::from(2);
        }
    };
    if let Some(earlier) = &cli.compare {
        let text = match std::fs::read_to_string(earlier) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("bughunt: could not read {}: {e}", earlier.display());
                return ExitCode::from(2);
            }
        };
        if let Err(e) = report.compare(&text, earlier.display().to_string()) {
            eprintln!("bughunt: {e}");
            return ExitCode::from(2);
        }
    }
    let text = output::render(&report, cli.format);
    match &cli.output {
        None => {
            // `bughunt scan . | head` closes the pipe early. That is not an error of ours.
            use std::io::Write;
            let _ = std::io::stdout().write_all(text.as_bytes());
        }
        Some(path) => {
            if let Err(e) = std::fs::write(path, text) {
                eprintln!("bughunt: could not write {}: {e}", path.display());
                return ExitCode::from(2);
            }
            eprintln!("{} findings; report written to {}", report.findings.len(), path.display());
        }
    }
    if let Some(code) = report.exit {
        ExitCode::from(code)
    } else if !report.findings.is_empty() {
        ExitCode::from(1)
    } else if report.incomplete() {
        // A layer that did not run found nothing, which is not the same as nothing being there.
        eprintln!("bughunt: part of this did not run; see the report");
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}
