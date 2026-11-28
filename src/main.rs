use bughunt::{api, audit, doctor, fuzz, output, scan, tools, Ctx, Format};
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
}

#[derive(Subcommand)]
enum Cmd {
    /// What is installed, and how to get the rest
    Doctor,
    /// Every layer that can run on this repo, as one report
    Audit(audit::Args),
    /// Read the code (Opengrep, 30+ languages) and list what is worth a person's time
    Scan(scan::Args),
    /// Attack a running API (Schemathesis): server errors and missing login checks
    Api(api::Args),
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
        Cmd::Doctor => {
            doctor::run();
            return ExitCode::SUCCESS;
        }
        Cmd::Audit(a) => audit::run(&a, &ctx),
        Cmd::Scan(a) => scan::run(&a, &ctx),
        Cmd::Api(a) => api::run(&a, &ctx),
        Cmd::Fuzz(a) => fuzz::run(&a, &ctx),
    };
    let report = match report {
        Ok(r) => r,
        Err(e) => {
            eprintln!("bughunt: {e}");
            return ExitCode::from(2);
        }
    };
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
    if !report.findings.is_empty() {
        ExitCode::from(1)
    } else if report.incomplete() {
        // A layer that did not run found nothing, which is not the same as nothing being there.
        eprintln!("bughunt: part of this did not run; see the report");
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}
