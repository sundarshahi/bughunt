//! Finding and running the outside tools, and a few small helpers.

use crate::Result;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn home() -> PathBuf {
    PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
}

pub fn cache_dir() -> PathBuf {
    std::env::var_os("XDG_CACHE_HOME").map(PathBuf::from).unwrap_or_else(|| home().join(".cache")).join("bughunt")
}

pub fn default_out_dir() -> PathBuf {
    cache_dir().join("out")
}

pub fn rules_dir() -> PathBuf {
    std::env::var_os("BUGHUNT_RULES").map(PathBuf::from).unwrap_or_else(|| cache_dir().join("opengrep-rules"))
}

/// Tools installed for one user are often off PATH in a non-login shell. Added last, so PATH still wins.
pub fn extend_path() {
    let mut dirs: Vec<PathBuf> = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).collect();
    dirs.extend([home().join(".local/bin"), home().join(".cargo/bin")]);
    if let Ok(joined) = std::env::join_paths(dirs) {
        std::env::set_var("PATH", joined);
    }
}

pub fn which(cmd: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?).map(|d| d.join(cmd)).find(|p| p.is_file())
}

pub fn need(cmd: &str) -> Result<()> {
    which(cmd).map(|_| ()).ok_or_else(|| format!("{cmd} is not installed (run: bughunt doctor)"))
}

/// The command at low priority: a scan or a fuzz run should not make the machine unusable.
pub fn niced(program: &str) -> Command {
    if which("nice").is_none() {
        return Command::new(program);
    }
    let mut c = Command::new("nice");
    c.args(["-n", "10", program]);
    c
}

/// Runs to the end with everything it prints in `log`. Ok(true) when it exited with success.
pub fn run_logged(cmd: &mut Command, log: &Path) -> Result<bool> {
    run_for(cmd, log, u64::MAX).map(|r| r.ok)
}

pub struct Ran {
    pub ok: bool,
    /// It was still running at the limit, or the person asked to skip or stop, and was stopped.
    pub timed_out: bool,
}

/// Like `run_logged`, but never longer than `limit` seconds: a fuzzer that hangs, or one that has
/// no time limit of its own, is stopped.
pub fn run_for(cmd: &mut Command, log: &Path, limit: u64) -> Result<Ran> {
    let file = File::create(log).map_err(|e| format!("could not write {}: {e}", log.display()))?;
    let err = file.try_clone().map_err(|e| e.to_string())?;
    let status = wait(cmd.stdin(Stdio::null()).stdout(file).stderr(err), limit)?;
    Ok(Ran { ok: status.is_some_and(|s| s.success()), timed_out: status.is_none() })
}

/// Starts the command and waits for it, at most `limit` seconds, and less when the person asks the
/// live screen to skip or stop. None: it was stopped. The caller sets where its output goes.
// ponytail: kills the direct child only; a tool that starts its own children (uvx) may leave them
// running until they finish. Put each in its own process group if that ever matters.
pub fn wait(cmd: &mut Command, limit: u64) -> Result<Option<std::process::ExitStatus>> {
    let mut child = cmd.spawn().map_err(|e| format!("could not start {}: {e}", cmd.get_program().to_string_lossy()))?;
    let started = std::time::Instant::now();
    let mut pause = 5;
    loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            return Ok(Some(status));
        }
        if started.elapsed().as_secs() >= limit || crate::progress::cancelled() {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(None);
        }
        std::thread::sleep(std::time::Duration::from_millis(pause));
        pause = (pause * 2).min(100);
    }
}

/// What the command printed, when it ran and succeeded.
pub fn capture(cmd: &mut Command) -> Option<String> {
    let out = cmd.stdin(Stdio::null()).stderr(Stdio::null()).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub fn read_lossy(path: &Path) -> String {
    std::fs::read(path).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default()
}

pub fn dir_name(dir: &Path) -> String {
    dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "root".into())
}

/// A finding's identity: the same parts always give the same value, on any machine.
/// From SHA-256, so a line cannot be written to match a finding someone already reviewed.
pub fn fingerprint(parts: &[&str]) -> String {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    for part in parts {
        hash.update(part.as_bytes());
        hash.update([0]);
    }
    hash.finalize().iter().take(8).map(|b| format!("{b:02x}")).collect()
}

pub fn thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Today's date in UTC as 2026-11-28, from the clock alone.
pub fn today() -> String {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    civil((secs / 86_400) as i64)
}

/// Days since 1970-01-01 as a calendar date.
fn civil(days: i64) -> String {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (day, month) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

/// Text from a scanned repo, safe to print on a terminal: no escape codes, no extra lines.
pub fn printable(text: &str) -> String {
    text.chars().map(|c| if c.is_control() { '?' } else { c }).collect()
}

pub fn cut(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fingerprint_depends_on_where_its_parts_are_split() {
        assert_ne!(fingerprint(&["ab", "c"]), fingerprint(&["a", "bc"]));
        assert_eq!(fingerprint(&["rule", "a.rb"]), fingerprint(&["rule", "a.rb"]));
        assert_eq!(fingerprint(&[]).len(), 16);
    }

    #[test]
    fn days_become_calendar_dates() {
        assert_eq!(civil(0), "1970-01-01");
        assert_eq!(civil(59), "1970-03-01");
        assert_eq!(civil(11_016), "2000-02-29");
        assert_eq!(civil(20_785), "2026-11-28");
    }

    #[test]
    fn numbers_are_grouped_in_threes() {
        assert_eq!(thousands(0), "0");
        assert_eq!(thousands(999), "999");
        assert_eq!(thousands(9154), "9,154");
        assert_eq!(thousands(1234567), "1,234,567");
    }
}
