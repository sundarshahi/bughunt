//! `bughunt.toml`: what one repo adds to the built-in rules. Every key is optional.

use crate::Result;
use regex::Regex;
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Deserialize, Default, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub scan: Scan,
    pub api: Api,
    pub fuzz: Fuzz,
}

#[derive(Deserialize, Default, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct Scan {
    /// Patterns for rule names to leave out, on top of the built-in style and housekeeping rules.
    pub ignore_rules: Vec<String>,
    /// Patterns for paths that are not shipped code.
    pub ignore_paths: Vec<String>,
    /// File of findings already reviewed, relative to the repo.
    pub baseline: Option<PathBuf>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct Api {
    /// Only routes under this prefix are attacked (default `/api/`).
    pub path_prefix: Option<String>,
    /// Patterns for controllers that answer without a login on purpose.
    pub public: Vec<String>,
    /// Patterns for routes never to call.
    pub skip: Vec<String>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct Fuzz {
    /// Seconds per target.
    pub seconds: Option<u64>,
}

/// The named file, or `bughunt.toml` in `dir` when there is one.
pub fn load(explicit: Option<&Path>, dir: &Path) -> Result<Config> {
    let path = match explicit {
        Some(p) => p.to_path_buf(),
        None => {
            let p = dir.join("bughunt.toml");
            if !p.is_file() {
                return Ok(Config::default());
            }
            p
        }
    };
    let text = std::fs::read_to_string(&path).map_err(|e| format!("could not read {}: {e}", path.display()))?;
    toml::from_str(&text).map_err(|e| format!("{}: {}", path.display(), e.message()))
}

/// The built-in pattern and the config's own, as one.
pub fn pattern(builtin: &str, extra: &[String], key: &str) -> Result<Regex> {
    let mut all = vec![builtin.to_string()];
    for e in extra {
        Regex::new(e).map_err(|_| format!("{key}: {e:?} is not a valid pattern"))?;
        all.push(format!("(?:{e})"));
    }
    Regex::new(&all.join("|")).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_misspelt_key_is_an_error_not_a_silent_default() {
        let err = toml::from_str::<Config>("[scan]\nignore_rule = ['x']").unwrap_err();
        assert!(err.message().contains("ignore_rule"), "{}", err.message());
        assert!(toml::from_str::<Config>("[scan]\nignore_rules = ['x']\n[fuzz]\nseconds = 30").is_ok());
    }

    #[test]
    fn a_repo_pattern_adds_to_the_built_in_one() {
        let re = pattern("built-in", &["my-(rule|check)".into()], "scan.ignore_rules").unwrap();
        assert!(re.is_match("the-built-in-rule") && re.is_match("my-check") && !re.is_match("other"));
        assert!(pattern("x", &["(".into()], "scan.ignore_rules").unwrap_err().contains("scan.ignore_rules"));
    }
}
