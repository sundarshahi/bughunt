//! The live screens: what can run here, a run as it happens, the summary, the findings and the lab
//! score. Only on a terminal: a pipe, a file, CI or `--plain` gets the plain report, and every
//! screen has a command that does the same without it.

use crate::finding::{Report, Severity};
use crate::output::{label, risk_of, verdict_of};
use crate::tools::{self, cut, printable};
use crate::{progress, Format, Result};
use ratatui::crossterm::event::{self, Event as Input, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Margin, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Wrap};
use ratatui::{DefaultTerminal, Frame};
use serde::Deserialize;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The palette, defined once. Named terminal colours, so the screens follow the person's own light
/// or dark theme; NO_COLOR leaves only bold and dim.
mod ink {
    use super::*;

    fn fg(c: Color) -> Style {
        if std::env::var_os("NO_COLOR").is_some() {
            Style::new()
        } else {
            Style::new().fg(c)
        }
    }
    pub fn strong() -> Style {
        Style::new().add_modifier(Modifier::BOLD)
    }
    pub fn muted() -> Style {
        Style::new().add_modifier(Modifier::DIM)
    }
    pub fn heading() -> Style {
        muted().add_modifier(Modifier::BOLD)
    }
    pub fn accent() -> Style {
        fg(Color::Cyan)
    }
    pub fn good() -> Style {
        fg(Color::Green)
    }
    pub fn warn() -> Style {
        fg(Color::Yellow)
    }
    pub fn sev(s: Severity) -> Style {
        match s {
            Severity::Critical => fg(Color::Red).add_modifier(Modifier::BOLD),
            Severity::High => fg(Color::Indexed(208)),
            Severity::Medium => fg(Color::Yellow),
            Severity::Low => muted(),
        }
    }
}

/// Live screens only where a person is watching.
pub fn available(plain: bool) -> bool {
    !plain
        && std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal()
        && std::env::var("TERM").map_or(true, |t| t != "dumb")
}

#[derive(clap::Args)]
pub struct ViewArgs {
    /// A JSON report (`--format json`, or the report.json a live run saves)
    pub report: PathBuf,
}

// ---------------------------------------------------------------------------------------------
// What the screens show: a report, from a run or from a JSON file. Every string from a scanned
// repo is made printable once, here.

#[derive(Deserialize, Clone)]
struct Item {
    layer: String,
    severity: Severity,
    rule: String,
    subject: String,
    message: String,
    #[serde(default)]
    evidence: Vec<String>,
    fix: Option<String>,
    #[serde(default)]
    references: Vec<String>,
    status: Option<String>,
}

#[derive(Deserialize, Clone)]
struct Sec {
    layer: String,
    title: String,
    ran: bool,
    #[serde(default)]
    lines: Vec<String>,
}

#[derive(Deserialize)]
struct Data {
    command: String,
    target: String,
    #[serde(default)]
    sections: Vec<Sec>,
    findings: Vec<Item>,
    #[serde(default)]
    compared_with: Option<String>,
    #[serde(default)]
    fixed: Vec<serde_json::Value>,
    /// Where this run saved report.json and report.html.
    #[serde(skip)]
    saved: Option<PathBuf>,
    /// The run's exit status; none for a report opened from a file.
    #[serde(skip)]
    status: Option<u8>,
    /// The command to run again with `--compare`.
    #[serde(skip)]
    again: Option<String>,
}

impl Data {
    fn of(report: &Report) -> Result<Data> {
        let value = serde_json::to_value(report).map_err(|e| e.to_string())?;
        Self::parse(value, "this run")
    }

    fn parse(value: serde_json::Value, name: &str) -> Result<Data> {
        let mut d: Data = serde_json::from_value(value)
            .map_err(|e| format!("{name} is not a bughunt JSON report (--format json): {e}"))?;
        let clean = |s: &mut String| *s = printable(s);
        clean(&mut d.target);
        for f in &mut d.findings {
            for s in [&mut f.layer, &mut f.rule, &mut f.subject, &mut f.message] {
                clean(s);
            }
            f.evidence.iter_mut().chain(f.references.iter_mut()).chain(f.fix.iter_mut()).for_each(clean);
        }
        for s in &mut d.sections {
            clean(&mut s.title);
            s.lines.iter_mut().for_each(clean);
        }
        // Most serious first, each level in the order the layers reported it.
        d.findings.sort_by_key(|f| f.severity);
        Ok(d)
    }

    fn counts(&self) -> [usize; 4] {
        Severity::ALL.map(|s| self.findings.iter().filter(|f| f.severity == s).count())
    }

    fn incomplete(&self) -> bool {
        self.sections.iter().any(|s| !s.ran)
    }
}

impl Item {
    /// The first sentence of the message: what a person scans a list for.
    fn title(&self) -> String {
        let first = self.message.split(". ").next().unwrap_or("").trim_end_matches('.');
        if first.is_empty() {
            self.rule.rsplit('.').next().unwrap_or(&self.rule).to_string()
        } else {
            first.to_string()
        }
    }

    /// The command that shows it again, when the finding has one; otherwise where it is.
    fn reproduce(&self) -> String {
        let command = self.evidence.iter().find(|e| e.starts_with("curl ") || e.starts_with("grpcurl "));
        command.cloned().unwrap_or_else(|| self.subject.clone())
    }
}

fn layer_word(layer: &str) -> &str {
    match layer {
        "scan" => "code",
        "deps" => "packages",
        "infra" => "infrastructure",
        other => other,
    }
}

// ---------------------------------------------------------------------------------------------
// Pieces every screen uses.

fn err(e: std::io::Error) -> String {
    format!("the terminal: {e}")
}

fn key_pressed(timeout: Duration) -> Result<Option<KeyEvent>> {
    if !event::poll(timeout).map_err(err)? {
        return Ok(None);
    }
    match event::read().map_err(err)? {
        // Some terminals send Enter as ctrl-J or ctrl-M.
        Input::Key(k) if k.kind != KeyEventKind::Release => match k.code {
            KeyCode::Char('j' | 'm') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                Ok(Some(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)))
            }
            _ => Ok(Some(k)),
        },
        _ => Ok(None),
    }
}

/// A letter typed into a field, not a shortcut.
fn plain_char(k: &KeyEvent) -> bool {
    !k.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
}

fn ctrl_c(k: &KeyEvent) -> bool {
    k.code == KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL)
}

/// The page inside its margins, split into header, body and footer.
fn frame(f: &mut Frame, left: &str, right: &str) -> (Rect, Rect) {
    let page = f.area().inner(Margin::new(2, 1));
    let [head, _, body, _, foot] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(1),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .areas(page);
    f.render_widget(Paragraph::new(Line::styled(left.to_string(), ink::muted())), head);
    f.render_widget(Paragraph::new(Line::styled(right.to_string(), ink::muted()).right_aligned()), head);
    (body, foot)
}

fn footer(f: &mut Frame, area: Rect, keys: &[(&str, &str)], note: Option<(String, Style)>) {
    // When the line is short, the keys before the last two (back, quit) go first.
    let mut keys = keys.to_vec();
    let room = (area.width as usize).saturating_sub(note.as_ref().map_or(0, |n| n.0.chars().count() + 3));
    let width = |k: &[(&str, &str)]| k.iter().map(|(a, b)| a.chars().count() + b.chars().count() + 4).sum::<usize>();
    while width(&keys) > room && keys.len() > 2 {
        keys.remove(keys.len() - 3);
    }
    let mut spans = Vec::new();
    for (i, (key, what)) in keys.iter().enumerate() {
        if i > 0 {
            spans.push(Span::raw("   "));
        }
        spans.push(Span::styled(key.to_string(), ink::strong()));
        spans.push(Span::styled(format!(" {what}"), ink::muted()));
    }
    f.render_widget(Paragraph::new(Line::from(spans)), area);
    if let Some((text, style)) = note {
        f.render_widget(Paragraph::new(Line::styled(text, style).right_aligned()), area);
    }
}

fn heading(text: &str) -> Line<'static> {
    Line::styled(text.to_uppercase(), ink::heading())
}

fn sev_tag(s: Severity) -> Span<'static> {
    Span::styled(format!("{:<5}", label(s)), ink::sev(s))
}

fn clock(d: Duration) -> String {
    let s = d.as_secs();
    format!("{}:{:02}", s / 60, s % 60)
}

/// "Critical risk: fix before anything else", and the sentence after it.
fn risk_lines(worst: Option<Severity>, incomplete: bool) -> (String, String) {
    let words = risk_of(worst, incomplete);
    match words.split_once(": ") {
        Some((level, rest)) => {
            let (first, more) = rest.split_once(". ").unwrap_or((rest, ""));
            (format!("{level} risk: {}", first.trim_end_matches('.')), more.to_string())
        }
        None => (words.to_string(), String::new()),
    }
}

fn copy(text: &str) -> &'static str {
    use std::io::Write;
    use std::process::{Command, Stdio};
    for (program, args) in [("pbcopy", &[][..]), ("wl-copy", &[][..]), ("xclip", &["-selection", "clipboard"][..])] {
        if tools::which(program).is_none() {
            continue;
        }
        let child =
            Command::new(program).args(args).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
        if let Ok(mut child) = child {
            let sent = child.stdin.take().is_some_and(|mut i| i.write_all(text.as_bytes()).is_ok());
            if sent && child.wait().is_ok_and(|s| s.success()) {
                return "copied";
            }
        }
    }
    // A terminal that supports OSC 52 puts it on the clipboard, even over ssh.
    let mut out = std::io::stdout();
    let _ = write!(out, "\x1b]52;c;{}\x07", crate::ai::base64(text));
    let _ = out.flush();
    "sent to the terminal's clipboard"
}

fn open_file(path: &Path) -> bool {
    use std::process::{Command, Stdio};
    let program = if cfg!(target_os = "macos") { "open" } else { "xdg-open" };
    tools::which(program).is_some()
        && Command::new(program)
            .arg(path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok()
}

// ---------------------------------------------------------------------------------------------
// Start: `bughunt` with no command.

pub enum Choice {
    Run(Vec<String>),
    Open(PathBuf),
    Quit,
}

struct Here {
    /// The folder, with the home folder as ~.
    place: String,
    about: String,
    engines: Vec<(Mark, &'static str, String)>,
    missing: usize,
    last: Option<(PathBuf, String)>,
}

#[derive(Clone, Copy)]
enum Mark {
    Ready,
    Needs,
    Missing,
}

fn look_around(out_dir: &Path) -> Here {
    let dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let name = tools::dir_name(&dir);
    let mut langs: Vec<(&str, usize)> = Vec::new();
    let (mut docker, mut terraform, mut workflows) = (false, false, false);
    let mut todo = vec![(dir.clone(), 0)];
    let mut seen = 0;
    while let Some((d, depth)) = todo.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else { continue };
        for e in entries.flatten() {
            seen += 1;
            if seen > 5_000 {
                break;
            }
            let file = e.file_name().to_string_lossy().into_owned();
            let path = e.path();
            if path.is_dir() {
                let skip = ["node_modules", "target", "vendor", "dist", "build", ".git"].contains(&file.as_str())
                    || (file.starts_with('.') && file != ".github");
                if !skip && depth < 4 {
                    todo.push((path, depth + 1));
                }
                continue;
            }
            docker |= file.starts_with("Dockerfile");
            workflows |= path.to_string_lossy().contains(".github/workflows/");
            let ext = file.rsplit_once('.').map(|(_, x)| x).unwrap_or("");
            terraform |= ext == "tf";
            let lang = match ext {
                "rs" => "Rust",
                "go" => "Go",
                "py" => "Python",
                "ts" | "tsx" => "TypeScript",
                "js" | "jsx" | "mjs" | "cjs" => "JavaScript",
                "rb" => "Ruby",
                "java" | "kt" => "Java",
                "c" | "h" | "cc" | "cpp" | "hpp" => "C/C++",
                "php" => "PHP",
                "cs" => "C#",
                "swift" => "Swift",
                _ => continue,
            };
            match langs.iter_mut().find(|l| l.0 == lang) {
                Some(l) => l.1 += 1,
                None => langs.push((lang, 1)),
            }
        }
    }
    langs.sort_by_key(|l| std::cmp::Reverse(l.1));
    let mut parts: Vec<String> = langs.iter().take(3).map(|l| l.0.to_string()).collect();
    if docker {
        parts.push("a Dockerfile".into());
    }
    if terraform {
        parts.push("Terraform".into());
    }
    if workflows {
        parts.push("GitHub workflows".into());
    }
    let what = match parts.len() {
        0 => String::new(),
        1 => parts[0].clone(),
        n => format!("{} and {}", parts[..n - 1].join(", "), parts[n - 1]),
    };
    let git = dir.join(".git").exists();
    let about = match (git, what.is_empty()) {
        (true, false) => format!("This folder is a git repo with {what}."),
        (false, false) => format!("This folder has {what}. It is not a git repo, so its history is not searched."),
        (true, true) => "This folder is a git repo with no code bughunt recognises.".into(),
        (false, true) => "This folder has no code bughunt recognises. Run bughunt in a repo.".into(),
    };

    let has = |c: &str| tools::which(c).is_some();
    let one = |cmd: &str| {
        if has(cmd) {
            (Mark::Ready, cmd.to_string())
        } else {
            (Mark::Missing, format!("{cmd} is missing"))
        }
    };
    let mut engines = Vec::new();
    for (layer, cmd) in [("code", "opengrep"), ("packages", "osv-scanner"), ("secrets", "gitleaks")] {
        let (mark, text) = one(cmd);
        engines.push((mark, layer, text));
    }
    engines.push(match (has("trivy"), has("uvx")) {
        (true, true) => (Mark::Ready, "infrastructure", "trivy, zizmor".into()),
        (true, false) => (Mark::Missing, "infrastructure", "trivy; zizmor needs uv".into()),
        (false, true) => (Mark::Missing, "infrastructure", "zizmor; trivy is missing".into()),
        (false, false) => (Mark::Missing, "infrastructure", "trivy and uv are missing".into()),
    });
    engines.push((Mark::Ready, "fuzz", "the repo's own fuzz targets, when it has some".into()));
    engines.push((Mark::Needs, "web, api", "need a running app".into()));
    let agent = ["claude", "codex", "gemini", "copilot"].into_iter().find(|a| has(a));
    engines.push(match agent {
        Some(a) => (Mark::Needs, "ai agent", format!("{a} found; used only when you ask for it")),
        None => (Mark::Needs, "ai agent", "none of claude, codex, gemini or copilot found".into()),
    });
    let missing = engines.iter().filter(|e| matches!(e.0, Mark::Missing)).count();
    let json = out_dir.join(&name).join("report.json");
    let last = std::fs::read_to_string(&json)
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| v["generated"].as_str().map(str::to_string))
        .map(|day| (json, day));
    let home = std::env::var("HOME").unwrap_or_default();
    let place = dir.display().to_string();
    let place = match place.strip_prefix(&home) {
        Some(rest) if !home.is_empty() => format!("~{rest}"),
        _ => place,
    };
    Here { place, about, engines, missing, last }
}

enum Act {
    Audit,
    AskAddress,
    Open(PathBuf),
    Lab,
    Doctor,
}

pub fn start(out_dir: &Path) -> Result<Choice> {
    let here = look_around(out_dir);
    let mut menu: Vec<(&str, String, &str, Act)> = vec![
        (
            "Check everything here",
            "bughunt audit .".into(),
            "code, packages, secrets, infrastructure and fuzz targets",
            Act::Audit,
        ),
        (
            "…and a running web app",
            "asks for its address".into(),
            "the same, then crawls the app and attacks its pages",
            Act::AskAddress,
        ),
    ];
    if let Some((path, day)) = &here.last {
        menu.push((
            "Open the last report",
            format!("from {day}"),
            "the findings of the last check of this folder",
            Act::Open(path.clone()),
        ));
    }
    menu.push((
        "Try it on the lab",
        "21 planted holes".into(),
        "a shop that is vulnerable on purpose, attacked by every layer and scored",
        Act::Lab,
    ));
    if here.missing > 0 {
        let n = here.missing;
        let what = format!("{n} engine{} missing", if n == 1 { "" } else { "s" });
        menu.push(("Set up what is missing", what, "lists each engine and the command that installs it", Act::Doctor));
    }
    let mut pick = 0;
    let mut explain = false;
    let mut address: Option<String> = None;
    let mut problem: Option<String> = None;
    let mut term = ratatui::init();
    let choice = loop {
        let drawn = term.draw(|f| {
            let (body, foot) = frame(f, &here.place, &format!("bughunt {}", env!("CARGO_PKG_VERSION")));
            let mut lines = vec![
                Line::styled("bughunt · a full security check", ink::strong()),
                Line::styled(here.about.clone(), ink::muted()),
                Line::raw(""),
                heading("What can run here"),
            ];
            for (mark, layer, text) in &here.engines {
                let (sign, style) = match mark {
                    Mark::Ready => ("✓", ink::good()),
                    Mark::Needs => ("·", ink::muted()),
                    Mark::Missing => ("!", ink::warn()),
                };
                lines.push(Line::from(vec![
                    Span::styled(format!("  {sign} "), style),
                    Span::raw(format!("{layer:<16}")),
                    Span::styled(text.clone(), ink::muted()),
                ]));
            }
            lines.push(Line::raw(""));
            lines.push(heading("What to do"));
            for (i, (title, hint, what, _)) in menu.iter().enumerate() {
                let on = i == pick;
                lines.push(Line::from(vec![
                    Span::styled(if on { "  ▸ " } else { "    " }, ink::accent()),
                    Span::styled(format!("{title:<28}"), if on { ink::strong() } else { Style::new() }),
                    Span::styled(hint.clone(), ink::muted()),
                ]));
                if explain {
                    lines.push(Line::styled(format!("      {what}"), ink::muted()));
                }
            }
            if let Some(typed) = &address {
                lines.push(Line::raw(""));
                lines.push(Line::from(vec![
                    Span::styled("  Address of the running app: ", ink::strong()),
                    Span::styled(format!("{typed}▏"), ink::accent()),
                ]));
                let help = problem.clone().unwrap_or_else(|| "for example http://localhost:3000".into());
                let style = if problem.is_some() { ink::warn() } else { ink::muted() };
                lines.push(Line::styled(format!("  {help}"), style));
            }
            lines.push(Line::raw(""));
            lines.push(Line::styled("Every choice is a command that works without this screen.", ink::muted()));
            f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), body);
            if address.is_some() {
                footer(f, foot, &[("enter", "check"), ("esc", "back")], None);
            } else {
                footer(f, foot, &[("↑ ↓", "choose"), ("enter", "run"), ("?", "what each does"), ("q", "quit")], None);
            }
        });
        if let Err(e) = drawn {
            ratatui::restore();
            return Err(err(e));
        }
        let Some(k) = key_pressed(Duration::from_millis(250))? else { continue };
        if let Some(typed) = address.as_mut() {
            match k.code {
                KeyCode::Esc => {
                    address = None;
                    problem = None;
                }
                KeyCode::Enter => {
                    let url = typed.trim().to_string();
                    if url.starts_with("http://") || url.starts_with("https://") {
                        break Choice::Run(vec!["bughunt".into(), "audit".into(), ".".into(), "--web".into(), url]);
                    }
                    problem = Some("Start with http:// or https://".into());
                }
                KeyCode::Backspace => {
                    typed.pop();
                }
                KeyCode::Char(c) if plain_char(&k) => typed.push(c),
                _ if ctrl_c(&k) => break Choice::Quit,
                _ => {}
            }
            continue;
        }
        match k.code {
            KeyCode::Char('q') | KeyCode::Esc => break Choice::Quit,
            _ if ctrl_c(&k) => break Choice::Quit,
            KeyCode::Up | KeyCode::Char('k') => pick = pick.checked_sub(1).unwrap_or(menu.len() - 1),
            KeyCode::Down | KeyCode::Char('j') => pick = (pick + 1) % menu.len(),
            KeyCode::Char('?') => explain = !explain,
            KeyCode::Enter => {
                let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect();
                match &menu[pick].3 {
                    Act::Audit => break Choice::Run(args(&["bughunt", "audit", "."])),
                    Act::AskAddress => address = Some(String::new()),
                    Act::Open(path) => break Choice::Open(path.clone()),
                    Act::Lab => break Choice::Run(args(&["bughunt", "lab"])),
                    Act::Doctor => break Choice::Run(args(&["bughunt", "doctor"])),
                }
            }
            _ => {}
        }
    };
    ratatui::restore();
    Ok(choice)
}

// ---------------------------------------------------------------------------------------------
// A run as it happens.

enum State {
    Waiting,
    Running(Instant),
    Done { ran: bool, line: String, took: Duration },
}

struct Live {
    line: String,
    started: Instant,
    rows: Vec<(&'static str, String, State)>,
    found: Vec<Item>,
    stopping: Option<&'static str>,
}

impl Live {
    fn apply(&mut self, event: progress::Event) {
        match event {
            progress::Event::Plan(plan) => {
                self.rows = plan.into_iter().map(|(k, t)| (k, t, State::Waiting)).collect();
            }
            progress::Event::Start(key) => {
                if let Some(row) = self.rows.iter_mut().find(|r| r.0 == key) {
                    row.2 = State::Running(Instant::now());
                }
                if self.stopping == Some("skipping this layer") {
                    self.stopping = None;
                }
            }
            progress::Event::Done { layer, ran, line, findings } => {
                if let Some(row) = self.rows.iter_mut().find(|r| r.0 == layer) {
                    let took = match row.2 {
                        State::Running(t) => t.elapsed(),
                        _ => Duration::ZERO,
                    };
                    row.2 = State::Done { ran, line: printable(&line), took };
                }
                let part = serde_json::json!({"command": "run", "target": "", "findings": findings});
                if let Ok(more) = Data::parse(part, "this run") {
                    self.found.extend(more.findings);
                }
            }
        }
    }

    fn draw(&self, f: &mut Frame) {
        let (body, foot) = frame(f, &format!("$ {}", self.line), &format!("{} so far", clock(self.started.elapsed())));
        let mut lines = Vec::new();
        if self.rows.is_empty() {
            lines.push(Line::styled("Getting ready…", ink::muted()));
        }
        let spin = ["◐", "◓", "◑", "◒"][(self.started.elapsed().as_millis() / 150 % 4) as usize];
        let wide = (body.width as usize).saturating_sub(2 + 30 + 8);
        for (_, title, state) in &self.rows {
            let (sign, style, name, detail, time) = match state {
                State::Waiting => ("○", ink::muted(), ink::muted(), "waiting".to_string(), String::new()),
                State::Running(t) => (spin, ink::accent(), ink::strong(), "running".into(), clock(t.elapsed())),
                State::Done { ran: true, line, took } => ("✓", ink::good(), Style::new(), line.clone(), clock(*took)),
                State::Done { ran: false, line, took } => ("!", ink::warn(), Style::new(), line.clone(), clock(*took)),
            };
            lines.push(Line::from(vec![
                Span::styled(format!("{sign} "), style),
                Span::styled(format!("{:<30}", cut(title, 29)), name),
                Span::styled(format!("{:<wide$}", cut(&detail, wide.saturating_sub(1))), ink::muted()),
                Span::styled(format!("{time:>6}"), ink::muted()),
            ]));
        }
        lines.push(Line::raw(""));
        lines.push(heading("Found so far"));
        if self.found.is_empty() {
            lines.push(Line::styled("  nothing yet", ink::muted()));
        } else {
            for s in Severity::ALL {
                let n = self.found.iter().filter(|f| f.severity == s).count();
                lines.push(Line::from(vec![
                    Span::styled(format!("{n:>5}  "), ink::sev(s)),
                    Span::styled(s.word(), ink::muted()),
                ]));
            }
            if let Some(worst) = self.found.iter().min_by_key(|f| f.severity) {
                lines.push(Line::raw(""));
                lines.push(Line::from(vec![
                    Span::styled("  most serious  ", ink::muted()),
                    sev_tag(worst.severity),
                    Span::raw(cut(&worst.title(), (body.width as usize).saturating_sub(24))),
                ]));
            }
        }
        f.render_widget(Paragraph::new(lines), body);
        let note = self.stopping.map(|s| (format!("{s}…"), ink::warn()));
        footer(f, foot, &[("v", "found so far"), ("s", "skip layer"), ("ctrl-c", "stop, keep what ran")], note);
    }
}

pub type Job = Box<dyn FnOnce() -> Result<Report> + Send>;

/// Runs the job with the live screen, then shows the summary (or the lab's score) until the person
/// quits. Saves report.json and report.html next to the logs. Returns the report.
pub fn live(job: Job, line: String) -> Result<Report> {
    let (tx, rx) = std::sync::mpsc::channel();
    progress::listen(tx);
    let worker = std::thread::spawn(job);
    let mut term = ratatui::init();
    let mut live =
        Live { line: line.clone(), started: Instant::now(), rows: Vec::new(), found: Vec::new(), stopping: None };
    let shown = (|| -> Result<()> {
        while !worker.is_finished() {
            while let Ok(e) = rx.try_recv() {
                live.apply(e);
            }
            term.draw(|f| live.draw(f)).map_err(err)?;
            let Some(k) = key_pressed(Duration::from_millis(120))? else { continue };
            match k.code {
                KeyCode::Char('v') => {
                    let mut seen = Data {
                        command: "run".into(),
                        target: "found so far".into(),
                        sections: Vec::new(),
                        findings: live.found.clone(),
                        compared_with: None,
                        fixed: Vec::new(),
                        saved: None,
                        status: None,
                        again: None,
                    };
                    seen.findings.sort_by_key(|f| f.severity);
                    browse(&mut term, &mut seen, Screen::Findings, true)?;
                }
                KeyCode::Char('s') if live.stopping.is_none() => {
                    progress::skip();
                    live.stopping = Some("skipping this layer");
                }
                KeyCode::Char('q') => {
                    progress::stop();
                    live.stopping = Some("stopping");
                }
                _ if ctrl_c(&k) => {
                    progress::stop();
                    live.stopping = Some("stopping");
                }
                _ => {}
            }
        }
        Ok(())
    })();
    let report = match worker.join() {
        Ok(r) => r,
        Err(_) => Err("bughunt stopped unexpectedly; the logs folder has what ran".into()),
    };
    if let Err(e) = shown {
        ratatui::restore();
        return Err(e);
    }
    let report = match report {
        Ok(r) => r,
        Err(e) => {
            ratatui::restore();
            return Err(e);
        }
    };
    let mut data = Data::of(&report)?;
    data.saved = save(&report);
    data.status = Some(report.status());
    if report.command != "lab" && !line.contains("--compare") {
        data.again = data.saved.as_ref().map(|d| format!("{line} --compare {}", d.join("report.json").display()));
    }
    let first = if report.command == "lab" { Screen::Lab } else { Screen::Summary };
    let shown = browse(&mut term, &mut data, first, false);
    ratatui::restore();
    shown.map(|_| report)
}

fn save(report: &Report) -> Option<PathBuf> {
    let dir = PathBuf::from(&report.logs);
    std::fs::create_dir_all(&dir).ok()?;
    let json = crate::output::render(report, Format::Json);
    let html = crate::output::render(report, Format::Html);
    (std::fs::write(dir.join("report.json"), json).is_ok() && std::fs::write(dir.join("report.html"), html).is_ok())
        .then_some(dir)
}

/// What is left on the terminal after the screens close.
pub fn farewell(report: &Report) -> String {
    let (headline, _) = risk_lines(report.worst(), report.incomplete());
    let verdict = verdict_of(crate::output::counts(report), report.incomplete());
    let dir = PathBuf::from(&report.logs);
    let mut out = String::new();
    if let Some(score) = report.sections.iter().find(|s| s.layer == "lab").and_then(|s| s.lines.first()) {
        out.push_str(&format!("{score}\n"));
    }
    out.push_str(&format!("{headline}\n{verdict}\n"));
    if dir.join("report.json").is_file() {
        out.push_str(&format!("report: {}\n", dir.join("report.html").display()));
        out.push_str(&format!("again:  bughunt view {}\n", dir.join("report.json").display()));
    }
    out
}

/// `bughunt view report.json`.
pub fn view(path: &Path) -> Result<()> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("could not read {}: {e}", path.display()))?;
    let value: serde_json::Value = serde_json::from_str(&text)
        .map_err(|e| format!("{} is not a bughunt JSON report (--format json): {e}", path.display()))?;
    let mut data = Data::parse(value, &path.display().to_string())?;
    let mut term = ratatui::init();
    let first = if data.command == "lab" { Screen::Lab } else { Screen::Findings };
    let shown = browse(&mut term, &mut data, first, false);
    ratatui::restore();
    shown
}

// ---------------------------------------------------------------------------------------------
// Summary, findings and the lab score: one loop, three screens.

#[derive(Clone, Copy, PartialEq)]
enum Screen {
    Summary,
    Findings,
    Lab,
}

#[derive(Default)]
struct Browse {
    level: Option<Severity>,
    query: String,
    typing: bool,
    pick: usize,
    offset: usize,
    detail: bool,
    scroll: u16,
    note: Option<(String, Instant)>,
}

impl Browse {
    fn shown<'a>(&self, d: &'a Data) -> Vec<&'a Item> {
        let q = self.query.to_lowercase();
        d.findings
            .iter()
            .filter(|f| self.level.is_none_or(|l| f.severity == l))
            .filter(|f| {
                q.is_empty()
                    || [&f.message, &f.subject, &f.rule, &f.layer].iter().any(|s| s.to_lowercase().contains(&q))
            })
            .collect()
    }
}

/// Ok(()) when the person leaves. `back_only`: esc and q both return (the run is still going).
fn browse(term: &mut DefaultTerminal, d: &mut Data, first: Screen, back_only: bool) -> Result<()> {
    let mut screen = first;
    let mut b = Browse::default();
    let mut lab_scroll: u16 = 0;
    loop {
        if b.note.as_ref().is_some_and(|n| n.1.elapsed() > Duration::from_secs(3)) {
            b.note = None;
        }
        term.draw(|f| match screen {
            Screen::Summary => draw_summary(f, d),
            Screen::Findings => draw_findings(f, d, &mut b),
            Screen::Lab => draw_lab(f, d, lab_scroll),
        })
        .map_err(err)?;
        let Some(k) = key_pressed(Duration::from_millis(250))? else { continue };
        if ctrl_c(&k) {
            return Ok(());
        }
        if screen == Screen::Findings && b.typing {
            match k.code {
                KeyCode::Esc => {
                    b.typing = false;
                    b.query.clear();
                }
                KeyCode::Enter => b.typing = false,
                KeyCode::Backspace => {
                    b.query.pop();
                }
                KeyCode::Char(c) if plain_char(&k) => b.query.push(c),
                _ => {}
            }
            b.pick = 0;
            b.offset = 0;
            b.scroll = 0;
            continue;
        }
        match (screen, k.code) {
            (_, KeyCode::Char('q')) => return Ok(()),
            (Screen::Summary, KeyCode::Esc) => return Ok(()),
            (Screen::Lab, KeyCode::Esc) => return Ok(()),
            (Screen::Findings, KeyCode::Esc) if b.detail => b.detail = false,
            (Screen::Findings, KeyCode::Esc) if !b.query.is_empty() => b.query.clear(),
            (Screen::Findings, KeyCode::Esc) if back_only || first == Screen::Findings && d.sections.is_empty() => {
                return Ok(())
            }
            (Screen::Findings, KeyCode::Esc) => screen = if d.command == "lab" { Screen::Lab } else { Screen::Summary },
            (Screen::Summary | Screen::Lab, KeyCode::Char('v') | KeyCode::Enter) => screen = Screen::Findings,
            (Screen::Lab, KeyCode::Char('s')) => screen = Screen::Summary,
            (Screen::Summary, KeyCode::Char('l')) if d.command == "lab" => screen = Screen::Lab,
            (Screen::Lab, KeyCode::Down | KeyCode::Char('j')) => lab_scroll = lab_scroll.saturating_add(1),
            (Screen::Lab, KeyCode::Up | KeyCode::Char('k')) => lab_scroll = lab_scroll.saturating_sub(1),
            (Screen::Summary | Screen::Lab, KeyCode::Char('o')) => {
                if let Some(dir) = &d.saved {
                    let html = dir.join("report.html");
                    if !open_file(&html) {
                        b.note = Some((format!("open {}", html.display()), Instant::now()));
                    }
                }
            }
            (Screen::Findings, code) => {
                let n = b.shown(d).len();
                match code {
                    KeyCode::Down | KeyCode::Char('j') if n > 0 => {
                        b.pick = (b.pick + 1).min(n - 1);
                        b.scroll = 0;
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        b.pick = b.pick.saturating_sub(1);
                        b.scroll = 0;
                    }
                    KeyCode::Home | KeyCode::Char('g') => b.pick = 0,
                    KeyCode::End | KeyCode::Char('G') => b.pick = n.saturating_sub(1),
                    KeyCode::PageDown | KeyCode::Char(' ') => b.scroll = b.scroll.saturating_add(10),
                    KeyCode::PageUp => b.scroll = b.scroll.saturating_sub(10),
                    KeyCode::Enter => b.detail = !b.detail,
                    KeyCode::Char('/') => b.typing = true,
                    KeyCode::Char(c @ '0'..='4') => {
                        b.level = c.to_digit(10).and_then(|i| i.checked_sub(1)).map(|i| Severity::ALL[i as usize]);
                        b.pick = 0;
                        b.offset = 0;
                        b.scroll = 0;
                    }
                    KeyCode::Char('c') => {
                        if let Some(f) = b.shown(d).get(b.pick) {
                            let what = f.reproduce();
                            let how = copy(&what);
                            b.note = Some((format!("{how}: {}", cut(&what, 40)), Instant::now()));
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

fn exit_words(code: u8) -> &'static str {
    match code {
        0 => "nothing found",
        1 => "findings",
        _ => "part of this did not run",
    }
}

fn draw_summary(f: &mut Frame, d: &Data) {
    let (body, foot) = frame(f, &d.target, &format!("bughunt {}", env!("CARGO_PKG_VERSION")));
    let worst = d.findings.first().map(|f| f.severity);
    let (headline, more) = risk_lines(worst, d.incomplete());
    let mut lines = vec![
        Line::styled(headline, worst.map_or(ink::strong(), |w| ink::sev(w).add_modifier(Modifier::BOLD))),
        Line::styled(format!("{} {more}", verdict_of(d.counts(), d.incomplete())), ink::muted()),
    ];
    if let Some(earlier) = &d.compared_with {
        let new = d.findings.iter().filter(|f| f.status.as_deref() == Some("new")).count();
        lines.push(Line::styled(
            format!(
                "Compared with {earlier}: {new} new, {} still open, {} fixed.",
                d.findings.len() - new,
                d.fixed.len()
            ),
            ink::accent(),
        ));
    }
    if !d.findings.is_empty() {
        lines.push(Line::raw(""));
        lines.push(heading("Most serious"));
        let room = (body.width as usize).saturating_sub(8);
        for item in d.findings.iter().take(5) {
            let title = item.title();
            let first = item.subject.split(' ').next().unwrap_or("");
            let text = if title.contains(first) { title } else { format!("{title} · {}", item.subject) };
            lines.push(Line::from(vec![Span::raw("  "), sev_tag(item.severity), Span::raw(cut(&text, room))]));
        }
        if d.findings.len() > 5 {
            lines.push(Line::styled(format!("  and {} more", d.findings.len() - 5), ink::muted()));
        }
    }
    let missing: Vec<&Sec> = d.sections.iter().filter(|s| !s.ran).collect();
    if !missing.is_empty() {
        lines.push(Line::raw(""));
        lines.push(heading("Not covered"));
        for s in missing {
            lines.push(Line::from(vec![
                Span::styled("  ! ", ink::warn()),
                Span::raw(format!("{}  ", s.title)),
                Span::styled(s.lines.first().cloned().unwrap_or_default(), ink::muted()),
            ]));
        }
    }
    if let Some(dir) = &d.saved {
        lines.push(Line::raw(""));
        lines.push(heading("Report saved"));
        lines.push(Line::from(vec![Span::raw("  report.html  "), Span::styled("to read or send", ink::muted())]));
        lines.push(Line::from(vec![Span::raw("  report.json  "), Span::styled("for the next retest", ink::muted())]));
        lines.push(Line::styled(format!("  in {}", dir.display()), ink::muted()));
    }
    if let Some(again) = &d.again {
        lines.push(Line::raw(""));
        lines.push(heading("Next"));
        lines.push(Line::styled("  After fixing, see what changed:", ink::muted()));
        lines.push(Line::styled(format!("  {again}"), ink::accent()));
    }
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), body);
    let mut keys = vec![("v", "read the findings")];
    if d.saved.is_some() {
        keys.push(("o", "open report.html"));
    }
    if d.command == "lab" {
        keys.push(("l", "the lab score"));
    }
    keys.push(("q", "quit"));
    let note = d.status.map(|c| (format!("exit status {c}: {}", exit_words(c)), ink::muted()));
    footer(f, foot, &keys, note);
}

fn draw_lab(f: &mut Frame, d: &Data, scroll: u16) {
    let (body, foot) = frame(f, "$ bughunt lab", &format!("bughunt {}", env!("CARGO_PKG_VERSION")));
    let score = d.sections.iter().find(|s| s.layer == "lab");
    let mut lines = Vec::new();
    let rows = score.map(|s| s.lines.as_slice()).unwrap_or_default();
    let head = rows.first().cloned().unwrap_or_else(|| "This report has no lab score.".into());
    // "21 of 21 planted holes found, 0 missed, 0 not tested; 38 more findings that the key does not list"
    let (found, rest) = head.split_once(", ").unwrap_or((&head, ""));
    let any = |prefix: &str| rows.iter().skip(1).any(|r| r.starts_with(prefix));
    let style = if any("MISSED") {
        ink::sev(Severity::Critical)
    } else if any("not tested") {
        ink::warn().add_modifier(Modifier::BOLD)
    } else {
        ink::good().add_modifier(Modifier::BOLD)
    };
    lines.push(Line::styled(found.to_string(), style));
    lines.push(Line::styled(rest.replace(", ", " · ").replace("; ", " · "), ink::muted()));
    lines.push(Line::raw(""));
    for row in rows.iter().skip(1) {
        let (sign, style, text) = if let Some(t) = row.strip_prefix("found") {
            ("✓", ink::good(), t.trim())
        } else if let Some(t) = row.strip_prefix("MISSED") {
            ("✗", ink::sev(Severity::Critical), t.trim())
        } else {
            ("○", ink::muted(), row.strip_prefix("not tested").unwrap_or(row).trim())
        };
        // "SQL injection (by scan)" → name, then the layer, dimmed.
        let (name, by) = match text.rsplit_once(" (") {
            Some((n, b)) => (n.to_string(), b.trim_end_matches(')').trim_start_matches("by ").to_string()),
            None => (text.to_string(), String::new()),
        };
        // The layer ("infrastructure", 14) stays whole; the name gives way in a narrow terminal.
        let room = (body.width as usize).saturating_sub(4 + 16).clamp(20, 58);
        lines.push(Line::from(vec![
            Span::styled(format!("  {sign} "), style),
            Span::raw(format!("{:<room$}  ", cut(&name, room))),
            Span::styled(layer_word(&by).to_string(), ink::muted()),
        ]));
    }
    f.render_widget(Paragraph::new(lines).scroll((scroll, 0)), body);
    let read = format!("read all {} findings", d.findings.len());
    let mut keys = vec![("v", read.as_str()), ("s", "summary")];
    if d.saved.is_some() {
        keys.push(("o", "open report.html"));
    }
    keys.push(("q", "quit"));
    footer(f, foot, &keys, None);
}

fn draw_findings(f: &mut Frame, d: &Data, b: &mut Browse) {
    let shown = b.shown(d);
    let total = d.findings.len();
    let (body, foot) = frame(f, &format!("findings · {}", d.target), &format!("{} shown of {total}", shown.len()));
    let [chips, _, main] =
        Layout::vertical([Constraint::Length(1), Constraint::Length(1), Constraint::Min(1)]).areas(body);

    let counts = d.counts();
    let mut spans = Vec::new();
    let all = [(None, "all", total)]
        .into_iter()
        .chain(Severity::ALL.iter().zip(counts).map(|(s, n)| (Some(*s), s.word(), n)));
    for (level, word, n) in all {
        let on = b.level == level;
        let style = if on { ink::accent().add_modifier(Modifier::BOLD) } else { ink::muted() };
        spans.push(Span::styled(format!("{word} {n}"), style));
        spans.push(Span::raw("    "));
    }
    f.render_widget(Paragraph::new(Line::from(spans)), chips);
    let search = if b.typing {
        Line::styled(format!("/ {}▏", b.query), ink::accent())
    } else if !b.query.is_empty() {
        Line::styled(format!("matching \u{201c}{}\u{201d}", b.query), ink::accent())
    } else {
        Line::styled("/ to search", ink::muted())
    };
    f.render_widget(Paragraph::new(search.right_aligned()), chips);

    if shown.is_empty() {
        let why = if total == 0 {
            if d.incomplete() {
                "No findings, but part of this did not run: see the summary."
            } else {
                "No findings."
            }
        } else if !b.query.is_empty() {
            "Nothing matches the search. esc clears it."
        } else {
            "Nothing at this level. 0 shows every level."
        };
        f.render_widget(Paragraph::new(Line::styled(why, ink::muted())), main);
    } else {
        b.pick = b.pick.min(shown.len() - 1);
        let wide = main.width >= 100;
        let (list_area, detail_area) = if wide {
            let [l, _, r] =
                Layout::horizontal([Constraint::Percentage(42), Constraint::Length(3), Constraint::Min(20)])
                    .areas(main);
            (Some(l), Some(r))
        } else if b.detail {
            (None, Some(main))
        } else {
            (Some(main), None)
        };
        if let Some(area) = list_area {
            let h = area.height as usize;
            if b.pick < b.offset {
                b.offset = b.pick;
            } else if b.pick >= b.offset + h {
                b.offset = b.pick + 1 - h;
            }
            let room = (area.width as usize).saturating_sub(8);
            let rows: Vec<Line> = shown
                .iter()
                .enumerate()
                .skip(b.offset)
                .take(h)
                .map(|(i, item)| {
                    let on = i == b.pick;
                    Line::from(vec![
                        Span::styled(if on { "▸ " } else { "  " }, ink::accent()),
                        sev_tag(item.severity),
                        Span::styled(cut(&item.title(), room), if on { ink::strong() } else { Style::new() }),
                    ])
                })
                .collect();
            f.render_widget(Paragraph::new(rows), area);
        }
        if let Some(area) = detail_area {
            let item = shown[b.pick];
            let title = item.title();
            let mut lines = vec![Line::from(vec![sev_tag(item.severity), Span::styled(title.clone(), ink::strong())])];
            let mut place = format!("{} · {}", item.subject, layer_word(&item.layer));
            if let Some(status) = &item.status {
                place.push_str(&format!(" · {status}"));
            }
            lines.push(Line::styled(place, ink::muted()));
            if item.message.trim_end_matches('.') != title {
                lines.push(Line::raw(""));
                lines.push(Line::raw(item.message.clone()));
            }
            if !item.evidence.is_empty() {
                lines.push(Line::raw(""));
                lines.push(heading("Evidence"));
                lines.extend(item.evidence.iter().map(|e| Line::raw(e.clone())));
            }
            if let Some(fix) = &item.fix {
                lines.push(Line::raw(""));
                lines.push(heading("Fix"));
                lines.push(Line::raw(fix.clone()));
            }
            lines.push(Line::raw(""));
            let mut refs = item.references.clone();
            refs.push(format!("rule {}", item.rule));
            lines.push(Line::styled(refs.join(" · "), ink::muted()));
            f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }).scroll((b.scroll, 0)), area);
        }
    }

    let note = b.note.as_ref().map(|n| (n.0.clone(), ink::accent()));
    if b.typing {
        footer(f, foot, &[("enter", "keep"), ("esc", "clear")], note);
    } else {
        let narrow = main.width < 100;
        let mut keys = vec![("↑ ↓", "move"), ("0–4", "level"), ("/", "search"), ("c", "copy"), ("space", "scroll")];
        if narrow {
            keys.insert(1, ("enter", if b.detail { "list" } else { "details" }));
        }
        keys.push(("esc", "back"));
        keys.push(("q", "quit"));
        footer(f, foot, &keys, note);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn data() -> Data {
        let json = serde_json::json!({
            "command": "audit", "target": "shop\u{1b}[31m",
            "sections": [{"layer": "scan", "title": "Read the code", "ran": true, "lines": ["17 worth reading"]},
                         {"layer": "web", "title": "Web app", "ran": false, "lines": ["no address given"]}],
            "findings": [
                {"layer": "scan", "severity": "high", "rule": "a.b.sqli", "subject": "shop.py:69",
                 "message": "SQL built from user input. Use bound parameters.", "evidence": ["rows = execute(\u{7}x)"],
                 "fix": "Pass the value as a parameter.", "references": ["CWE-89"], "fingerprint": "1"},
                {"layer": "deps", "severity": "critical", "rule": "vulnerable-package", "subject": "django 3.2.0",
                 "message": "django 3.2.0 has 38 published vulnerabilities", "evidence": [], "fingerprint": "2"}]
        });
        Data::parse(json, "test").unwrap()
    }

    fn screen(d: &mut Data, which: Screen, b: &mut Browse, width: u16) -> String {
        let mut term = Terminal::new(TestBackend::new(width, 30)).unwrap();
        term.draw(|f| match which {
            Screen::Summary => draw_summary(f, d),
            Screen::Findings => draw_findings(f, d, b),
            Screen::Lab => draw_lab(f, d, 0),
        })
        .unwrap();
        let buf = term.backend().buffer().clone();
        (0..buf.area.height)
            .map(|y| (0..buf.area.width).map(|x| buf[(x, y)].symbol().to_string()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn a_report_is_shown_most_serious_first_and_never_prints_control_characters() {
        let mut d = data();
        assert_eq!(d.findings[0].severity, Severity::Critical);
        let text = screen(&mut d, Screen::Summary, &mut Browse::default(), 100);
        assert!(text.contains("Critical risk: fix before anything else"), "{text}");
        assert!(text.contains("Web app"), "what did not run is listed: {text}");
        let text = screen(&mut d, Screen::Findings, &mut Browse { pick: 1, ..Default::default() }, 120);
        assert!(text.contains("SQL built from user input"), "{text}");
        assert!(text.contains("Pass the value as a parameter."), "{text}");
        // The JSON report and the copy key use these strings too, not only the screen.
        assert_eq!(d.target, "shop?[31m");
        assert_eq!(d.findings[1].evidence, ["rows = execute(?x)"]);
    }

    #[test]
    fn the_level_and_the_search_narrow_the_list_and_say_so_when_empty() {
        let d = data();
        let b = Browse { level: Some(Severity::High), ..Default::default() };
        assert_eq!(b.shown(&d).len(), 1);
        let b = Browse { query: "DJANGO".into(), ..Default::default() };
        assert_eq!(b.shown(&d).len(), 1);
        let mut b = Browse { query: "nothing like it".into(), ..Default::default() };
        let mut d = d;
        assert!(screen(&mut d, Screen::Findings, &mut b, 120).contains("Nothing matches the search"));
    }

    #[test]
    fn the_lab_screen_reads_the_score() {
        let mut d = data();
        d.command = "lab".into();
        d.sections.insert(
            0,
            Sec {
                layer: "lab".into(),
                title: "Lab score".into(),
                ran: true,
                lines: vec![
                    "1 of 2 planted holes found, 1 missed, 0 not tested; 3 more findings that the key does not list"
                        .into(),
                    "found      SQL injection (by scan)".into(),
                    "MISSED     Reflected XSS (web or scan)".into(),
                    "found      A workflow running pull-request code with write access (by infra)".into(),
                ],
            },
        );
        let text = screen(&mut d, Screen::Lab, &mut Browse::default(), 100);
        assert!(text.contains("1 of 2 planted holes found"), "{text}");
        assert!(text.contains("✓ SQL injection") && text.contains("✗ Reflected XSS"), "{text}");
        // In a narrow terminal the names give way, so the layer that found each hole stays whole.
        let narrow = screen(&mut d, Screen::Lab, &mut Browse::default(), 75);
        assert!(narrow.contains("infrastructure"), "{narrow}");
    }

    #[test]
    fn the_risk_is_split_into_a_headline_and_the_rest() {
        assert_eq!(risk_lines(Some(Severity::High), false).0, "High risk: fix in the next release");
        assert_eq!(risk_lines(Some(Severity::Low), false).0, "Low risk: tidy up when convenient");
        assert!(risk_lines(None, true).0.starts_with("Unknown risk"));
    }
}
