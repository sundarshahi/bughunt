//! `bughunt audit`: every layer that can run on a repo, as one report.

use crate::finding::Report;
use crate::progress::{self, Step};
use crate::{ai, api, deps, fuzz, infra, scan, secrets, tools, web, Ctx, Result};
use std::path::PathBuf;

#[derive(clap::Args)]
pub struct Args {
    /// The repo to audit
    pub repo: PathBuf,
    /// Read a clean export of this branch or commit instead of the working files
    #[arg(long = "ref", value_name = "REF")]
    pub git_ref: Option<String>,
    /// Findings already reviewed: only new ones are reported
    #[arg(long, value_name = "FILE")]
    pub baseline: Option<PathBuf>,
    /// Scanner processes to run at once
    #[arg(long, default_value_t = 3)]
    pub jobs: u32,
    /// Seconds per fuzz target (default 60, or `fuzz.seconds` in bughunt.toml)
    #[arg(long)]
    pub seconds: Option<u64>,
    /// A running web app to crawl and scan too (http://localhost:3000)
    #[arg(long, value_name = "URL")]
    pub web: Option<String>,
    /// Check packages against a downloaded copy of the vulnerability database: no package name leaves this machine
    #[arg(long)]
    pub offline: bool,
    /// Leave a layer out: scan, deps, secrets, infra, fuzz
    #[arg(long, value_delimiter = ',', value_name = "LAYER")]
    pub skip: Vec<String>,
    /// Also attack the API running at this address (needs --spec or --rails-routes)
    #[arg(long)]
    pub url: Option<String>,
    /// OpenAPI file that describes the API
    #[arg(long, value_name = "FILE", requires = "url")]
    pub spec: Option<PathBuf>,
    /// Output of `bin/rails routes`, turned into a minimal description
    #[arg(long, value_name = "FILE", requires = "url")]
    pub rails_routes: Option<PathBuf>,
    /// File holding a test user's login token (or set BUGHUNT_TOKEN)
    #[arg(long, value_name = "FILE", requires = "url")]
    pub token_file: Option<PathBuf>,
    /// A GraphQL API: the path of its endpoint on --url
    #[arg(long, value_name = "PATH", requires = "url")]
    pub graphql: Option<String>,
    /// Two or more users, as NAME=TOKEN_FILE: checks that none can read another's data
    #[arg(long, value_name = "NAME=FILE", requires = "url")]
    pub peer: Vec<String>,
    /// Also send every method that changes data: only against a throwaway database
    #[arg(long, requires = "url")]
    pub write: bool,
    /// Every method, check and phase against the API: only against a throwaway database
    #[arg(long, requires = "url")]
    pub full: bool,
    /// Allow one API host that is not this machine: a test environment you own, never production
    #[arg(long, value_name = "HOST", requires = "url")]
    pub allow_host: Option<String>,
    /// Also use your own AI tool (claude, codex, gemini, copilot or auto). With --url or --web it is a
    /// pentest agent against the running app, testing the --peer users against each other. Without,
    /// it reads this repo for weaknesses in who may do what
    #[arg(long, value_name = "TOOL")]
    pub agent: Option<String>,
    /// The most minutes the agent may take
    #[arg(long, default_value_t = 15, value_name = "N")]
    pub agent_minutes: u64,
    /// The path of the app's AI chat endpoint, to test for prompt injection (e.g. /api/assistant)
    #[arg(long, value_name = "PATH")]
    pub chat: Option<String>,
}

/// The layers that read the repo itself. `api` and `web` run when given an address.
const LAYERS: [&str; 5] = ["scan", "deps", "secrets", "infra", "fuzz"];

pub fn run(a: &Args, ctx: &Ctx) -> Result<Report> {
    let repo = a.repo.canonicalize().ok().filter(|p| p.is_dir());
    let repo = repo.ok_or_else(|| format!("{} is not a directory", a.repo.display()))?;
    for layer in &a.skip {
        if !LAYERS.contains(&layer.as_str()) {
            return Err(format!("--skip {layer}: choose from {}", LAYERS.join(", ")));
        }
    }
    // The AI tests of the app need it running: its API address, or else its web address.
    let running = a.url.as_ref().or(a.web.as_ref());
    if running.is_none() && a.chat.is_some() {
        return Err("--chat tests the running app: add --url (its API) or --web (its pages)".into());
    }
    let skipped = |layer: &str| a.skip.iter().any(|s| s == layer);
    let name = tools::dir_name(&repo);
    let mut report = Report::new("audit", name.clone(), ctx.out_dir.join(&name).display().to_string());

    let mut steps: Vec<Step> = Vec::new();
    if !skipped("scan") {
        let args = scan::Args {
            repo: repo.clone(),
            git_ref: a.git_ref.clone(),
            jobs: a.jobs,
            all: false,
            broad: false,
            baseline: a.baseline.clone(),
            update_baseline: false,
        };
        steps.push(("scan", "Read the code", Box::new(move || scan::run(&args, ctx))));
    }
    if !skipped("deps") {
        let args = deps::Args { repo: repo.clone(), offline: a.offline };
        steps.push(("deps", "Known-vulnerable packages", Box::new(move || deps::run(&args, ctx))));
    }
    if !skipped("secrets") {
        let args = secrets::Args { repo: repo.clone(), no_history: false };
        steps.push(("secrets", "Leaked secrets", Box::new(move || secrets::run(&args, ctx))));
    }
    if !skipped("infra") {
        let args = infra::Args { repo: repo.clone() };
        steps.push(("infra", "Infrastructure", Box::new(move || infra::run(&args, ctx))));
    }
    if !skipped("fuzz") {
        let args = fuzz::Args { repo: repo.clone(), seconds: a.seconds, only: Vec::new() };
        steps.push(("fuzz", "Fuzz", Box::new(move || fuzz::run(&args, ctx))));
    }
    if let Some(url) = &a.url {
        let args = api::Args {
            url: url.clone(),
            spec: a.spec.clone(),
            rails_routes: a.rails_routes.clone(),
            graphql: a.graphql.clone(),
            token_file: a.token_file.clone(),
            peer: a.peer.clone(),
            examples: 8,
            write: a.write,
            full: a.full,
            allow_host: a.allow_host.clone(),
            extra: Vec::new(),
        };
        steps.push(("api", "Attack the API", Box::new(move || api::run(&args, ctx))));
    }
    if let Some(url) = &a.web {
        let args = web::Args { url: url.clone(), allow_host: a.allow_host.clone(), depth: 3, minutes: 30 };
        steps.push(("web", "Web app", Box::new(move || web::run(&args, ctx))));
    }
    if let (Some(url), true) = (running, a.agent.is_some() || a.chat.is_some()) {
        let args = ai::Args {
            url: url.clone(),
            chat: a.chat.clone(),
            chat_field: "message".into(),
            agent: a.agent.clone(),
            repo: Some(repo.clone()),
            minutes: a.agent_minutes,
            write: a.write || a.full,
            token_file: a.token_file.clone(),
            peer: a.peer.clone(),
            allow_host: a.allow_host.clone(),
        };
        steps.push(("ai", "AI", Box::new(move || ai::run(&args, ctx))));
    }
    if let (None, Some(agent)) = (running, &a.agent) {
        let args = ai::ReviewArgs { repo: repo.clone(), agent: agent.clone(), minutes: a.agent_minutes };
        steps.push(("review", "AI code review", Box::new(move || ai::review(&args, ctx))));
    }
    progress::run_steps(&mut report, steps);
    Ok(report)
}

/// A layer that cannot run is written into the report as such; the others still run.
pub fn layer(report: &mut Report, key: &'static str, title: &str, result: Result<Report>) {
    match result {
        Ok(done) => report.absorb(done),
        Err(why) => report.could_not_run(key, title, why),
    }
}
