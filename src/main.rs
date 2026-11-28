//! bughunt: find bugs in any product three ways. Read the code, attack the running API, fuzz the parsers.

mod api;
mod config;
mod doctor;
mod finding;
mod fuzz;
mod output;
mod scan;
mod tools;

use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;
use std::process::ExitCode;

pub type Result<T> = std::result::Result<T, String>;

#[derive(Parser)]
#[command(
    name = "bughunt",
    version,
    about = "Find bugs in any product three ways: read the code, attack the running API, fuzz the parsers",
    after_help = "Exit status: 0 nothing found, 1 findings, 2 could not run."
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
    /// Read the code (Opengrep, 30+ languages) and list what is worth a person's time
    Scan(scan::Args),
    /// Attack a running API (Schemathesis): server errors and missing login checks
    Api(api::Args),
    /// Run the repo's own fuzz targets (Rust cargo-fuzz, Go native)
    Fuzz(fuzz::Args),
}

#[derive(Clone, Copy, ValueEnum)]
pub enum Format {
    Text,
    Json,
    Sarif,
}

pub struct Ctx {
    pub out_dir: PathBuf,
    pub config: Option<PathBuf>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    tools::extend_path();
    let ctx = Ctx { out_dir: cli.out_dir.unwrap_or_else(tools::default_out_dir), config: cli.config };
    let report = match cli.cmd {
        Cmd::Doctor => {
            doctor::run();
            return ExitCode::SUCCESS;
        }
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
        None => print!("{text}"),
        Some(path) => {
            if let Err(e) = std::fs::write(path, text) {
                eprintln!("bughunt: could not write {}: {e}", path.display());
                return ExitCode::from(2);
            }
            eprintln!("{} findings; report written to {}", report.findings.len(), path.display());
        }
    }
    if report.findings.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
