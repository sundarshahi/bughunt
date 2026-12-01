use bughunt::finding::Report;
use bughunt::{
    ai, api, audit, deps, doctor, fuzz, infra, lab, output, recon, report, scan, secrets, tools, tui, web, Ctx, Format,
};
use clap::{CommandFactory, Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "bughunt",
    version,
    about = "Find bugs in any product three ways: read the code, attack the running API, fuzz the parsers",
    after_help = "Run bughunt with no command in a terminal to choose what to check.\n\nExit status: 0 nothing found, 1 findings, 2 could not run (in whole or in part)."
)]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
    /// How the report is written (default: what the --output file's name asks for, else text)
    #[arg(long, global = true, value_enum)]
    format: Option<Format>,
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
    /// A live site you have permission to test: a file naming its hosts, who gave the permission
    /// and until when. Hosts in it are attacked slowly, and only read unless it says otherwise
    #[arg(long, global = true, value_name = "FILE")]
    scope: Option<PathBuf>,
    /// No live screens: print the report as it is, even in a terminal
    #[arg(long, global = true)]
    plain: bool,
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
    /// List the hosts a domain has, from public certificate logs, and which answer to a name today.
    /// Nothing is sent to the hosts themselves
    Recon(recon::Args),
    /// Have your own AI tool read the code for weaknesses in who may do what: leads to verify, nothing is run
    Review(ai::ReviewArgs),
    /// Send one request for a pentest agent: only inside `bughunt ai`, only to the app under test
    #[command(hide = true)]
    Probe(ai::ProbeArgs),
    /// Run the repo's own fuzz targets (Rust, Go, Python, JavaScript, Ruby, Java, C/C++, PHP)
    Fuzz(fuzz::Args),
    /// Browse a saved JSON report in the terminal: the summary, every finding, its evidence and fix
    View(tui::ViewArgs),
    /// Make the report to hand over, from saved JSON reports: one run or several, as HTML, PDF or Markdown
    Report(report::Args),
}

fn main() -> ExitCode {
    tools::extend_path();
    let token = std::env::var(bughunt::TOKEN_ENV).ok();
    std::env::remove_var(bughunt::TOKEN_ENV);
    run(Cli::parse(), token, command_line())
}

fn run(cli: Cli, token: Option<String>, line: String) -> ExitCode {
    let format = cli.format.or_else(|| cli.output.as_deref().and_then(Format::of_file)).unwrap_or(Format::Text);
    let screens = format == Format::Text && cli.output.is_none() && tui::available(cli.plain);
    if format == Format::Pdf && cli.output.is_none() {
        eprintln!("bughunt: a PDF needs a file to go to: add --output report.pdf");
        return ExitCode::from(2);
    }
    let work = cli.out_dir.clone().unwrap_or_else(tools::default_out_dir);
    let scope = match cli.scope.as_deref().map(bughunt::scope::load).transpose() {
        Ok(scope) => scope,
        Err(e) => {
            eprintln!("bughunt: {e}");
            return ExitCode::from(2);
        }
    };
    let ctx = Ctx {
        out_dir: cli.out_dir.clone().unwrap_or_else(tools::default_out_dir),
        config: cli.config.clone(),
        token,
        scope,
    };
    let cmd = match cli.cmd {
        Some(cmd) => cmd,
        None if screens => match tui::start(&ctx.out_dir) {
            Ok(tui::Choice::Run(args)) => {
                let line = args.join(" ");
                return run(Cli::parse_from(args), ctx.token, line);
            }
            Ok(tui::Choice::Open(report)) => Cmd::View(tui::ViewArgs { report }),
            Ok(tui::Choice::Quit) => return ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("bughunt: {e}");
                return ExitCode::from(2);
            }
        },
        None => {
            let _ = Cli::command().print_help();
            return ExitCode::from(2);
        }
    };
    let live = screens && matches!(cmd, Cmd::Audit(_) | Cmd::Lab(_));
    let job: tui::Job = match cmd {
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
        Cmd::Doctor => {
            doctor::run();
            return ExitCode::SUCCESS;
        }
        Cmd::View(v) => {
            let shown = if screens {
                tui::view(&v.report)
            } else {
                Err("view needs a terminal; for a file, use --format markdown or html when you run the check".into())
            };
            return match shown {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("bughunt: {e}");
                    ExitCode::from(2)
                }
            };
        }
        Cmd::Ai(a) => Box::new(move || ai::run(&a, &ctx)),
        Cmd::Review(a) => Box::new(move || ai::review(&a, &ctx)),
        Cmd::Recon(a) => Box::new(move || recon::run(&a, &ctx)),
        Cmd::Lab(a) => Box::new(move || lab::run(&a, &ctx)),
        Cmd::Audit(a) => Box::new(move || audit::run(&a, &ctx)),
        Cmd::Scan(a) => Box::new(move || scan::run(&a, &ctx)),
        Cmd::Deps(a) => Box::new(move || deps::run(&a, &ctx)),
        Cmd::Secrets(a) => Box::new(move || secrets::run(&a, &ctx)),
        Cmd::Infra(a) => Box::new(move || infra::run(&a, &ctx)),
        Cmd::Api(a) => Box::new(move || api::run(&a, &ctx)),
        Cmd::Web(a) => Box::new(move || web::run(&a, &ctx)),
        Cmd::Fuzz(a) => Box::new(move || fuzz::run(&a, &ctx)),
        Cmd::Report(a) => Box::new(move || report::run(&a)),
    };
    let compare = cli.compare.clone();
    let job: tui::Job = Box::new(move || job().and_then(|r| compared(r, compare.as_deref())));
    let report = if live { tui::live(job, line) } else { job() };
    let report = match report {
        Ok(r) => r,
        Err(e) => {
            eprintln!("bughunt: {e}");
            return ExitCode::from(2);
        }
    };
    if live {
        print!("{}", tui::farewell(&report));
        return ExitCode::from(report.status());
    }
    let text = output::render(&report, format);
    match &cli.output {
        None => {
            // `bughunt scan . | head` closes the pipe early. That is not an error of ours.
            use std::io::Write;
            let _ = std::io::stdout().write_all(text.as_bytes());
        }
        Some(path) => {
            let written = match format {
                Format::Pdf => output::pdf(&text, path, &work),
                _ => std::fs::write(path, text).map_err(|e| format!("could not write {}: {e}", path.display())),
            };
            if let Err(e) = written {
                eprintln!("bughunt: {e}");
                return ExitCode::from(2);
            }
            eprintln!("{} findings; report written to {}", report.findings.len(), path.display());
        }
    }
    if report.exit.is_none() && report.findings.is_empty() && report.incomplete() {
        // A layer that did not run found nothing, which is not the same as nothing being there.
        eprintln!("bughunt: part of this did not run; see the report");
    }
    ExitCode::from(report.status())
}

/// A retest: marks the findings against an earlier JSON report.
fn compared(mut report: Report, earlier: Option<&std::path::Path>) -> bughunt::Result<Report> {
    if let Some(path) = earlier {
        let text = std::fs::read_to_string(path).map_err(|e| format!("could not read {}: {e}", path.display()))?;
        report.compare(&text, path.display().to_string())?;
    }
    Ok(report)
}

/// The command as the person typed it, to show and to suggest again.
fn command_line() -> String {
    let words: Vec<String> = std::env::args()
        .skip(1)
        .map(|w| {
            if w.is_empty() || w.contains(|c: char| !c.is_ascii_alphanumeric() && !"-_./=:@,".contains(c)) {
                format!("'{}'", w.replace('\'', "'\\''"))
            } else {
                w
            }
        })
        .collect();
    if words.is_empty() {
        "bughunt".into()
    } else {
        format!("bughunt {}", words.join(" "))
    }
}
