//! bughunt: find bugs in any product three ways. Read the code, attack the running API, fuzz the parsers.
//!
//! The library is what the `bughunt` program is made of. It is public so the fuzz targets in `fuzz/`
//! can reach it; it is not a stable API.

pub mod ai;
pub mod api;
pub mod audit;
pub mod config;
pub mod deps;
pub mod doctor;
pub mod finding;
pub mod fuzz;
pub mod infra;
pub mod lab;
pub mod output;
pub mod progress;
pub mod recon;
pub mod report;
pub mod scan;
pub mod scope;
pub mod secrets;
pub mod tools;
pub mod tui;
pub mod web;

use std::path::PathBuf;

pub type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Format {
    /// For reading in a terminal
    Text,
    /// For scripts
    Json,
    /// For code-scanning dashboards (SARIF 2.1.0)
    Sarif,
    /// A written report for a pull request or a job summary
    Markdown,
    /// A written report as one self-contained page
    Html,
    /// The written report as a PDF, to send to someone (needs Chrome, Chromium or Edge; and --output)
    Pdf,
}

impl Format {
    /// The format a file's name asks for: `report.pdf` is a PDF without `--format pdf`.
    pub fn of_file(path: &std::path::Path) -> Option<Format> {
        match path.extension()?.to_str()?.to_ascii_lowercase().as_str() {
            "json" => Some(Format::Json),
            "sarif" => Some(Format::Sarif),
            "md" | "markdown" => Some(Format::Markdown),
            "html" | "htm" => Some(Format::Html),
            "pdf" => Some(Format::Pdf),
            _ => None,
        }
    }
}

pub struct Ctx {
    pub out_dir: PathBuf,
    pub config: Option<PathBuf>,
    /// The login token for `api`, taken out of the environment at start so that nothing else
    /// bughunt runs (a scanner, a repo's own fuzz targets) can read it.
    pub token: Option<String>,
    /// The hosts that may be attacked besides this machine, from `--scope`.
    pub scope: Option<scope::Scope>,
}

pub const TOKEN_ENV: &str = "BUGHUNT_TOKEN";
