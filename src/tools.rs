//! Finding and running the outside tools, and a few small helpers.

use crate::Result;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn home() -> PathBuf {
    PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
}

fn cache_dir() -> PathBuf {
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
    let file = File::create(log).map_err(|e| format!("could not write {}: {e}", log.display()))?;
    let err = file.try_clone().map_err(|e| e.to_string())?;
    let status = cmd
        .stdin(Stdio::null())
        .stdout(file)
        .stderr(err)
        .status()
        .map_err(|e| format!("could not start {}: {e}", cmd.get_program().to_string_lossy()))?;
    Ok(status.success())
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

/// A finding's identity, stable across runs and Rust versions (FNV-1a, 64 bit).
pub fn fingerprint(parts: &[&str]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for part in parts {
        for b in part.bytes().chain([0]) {
            h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
        }
    }
    format!("{h:016x}")
}

pub fn thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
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
    fn numbers_are_grouped_in_threes() {
        assert_eq!(thousands(0), "0");
        assert_eq!(thousands(999), "999");
        assert_eq!(thousands(9154), "9,154");
        assert_eq!(thousands(1234567), "1,234,567");
    }
}
