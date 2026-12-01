//! A scope file: the hosts a run may attack that are not this machine, and on whose word.
//! Without one, bughunt attacks this machine, or the one test host `--allow-host` names.
//! A host in scope is attacked slowly and only read, unless the file says otherwise.

use crate::api::{host_of, is_local};
use crate::Result;
use serde::Deserialize;
use std::path::Path;

/// The pace against a site that is not this machine, when the file sets none.
const RATE: u32 = 10;
const MAX_RATE: u32 = 50;

#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    /// Who gave permission to test: a name and a role.
    pub authorized_by: String,
    /// The agreement, ticket or bounty programme the permission is under.
    #[serde(default)]
    pub reference: Option<String>,
    /// The last day the permission holds, as 2026-12-31.
    pub valid_until: String,
    /// The exact host names that may be attacked.
    pub hosts: Vec<String>,
    /// The most requests a second.
    #[serde(default)]
    pub rate: Option<u32>,
    /// Whether requests that change data may be sent.
    #[serde(default)]
    pub write: bool,
}

pub fn load(path: &Path) -> Result<Scope> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("could not read {}: {e}", path.display()))?;
    let scope: Scope = toml::from_str(&text).map_err(|e| format!("{}: {}", path.display(), e.message()))?;
    scope.checked(&crate::tools::today()).map_err(|e| format!("{}: {e}", path.display()))
}

impl Scope {
    /// The scope with its host names in lower case, or why it cannot be used today.
    fn checked(mut self, today: &str) -> Result<Scope> {
        if self.authorized_by.trim().is_empty() {
            return Err("authorized_by is empty: name the person who gave permission to test, and their role".into());
        }
        let d = self.valid_until.as_bytes();
        let dated = d.len() == 10
            && d.iter().enumerate().all(|(i, c)| if i == 4 || i == 7 { *c == b'-' } else { c.is_ascii_digit() });
        if !dated {
            return Err(format!(
                "valid_until {:?}: give the last day of the permission as 2026-12-31",
                self.valid_until
            ));
        }
        if self.valid_until.as_str() < today {
            return Err(format!(
                "the permission ended on {}. Get it renewed before testing again, then change valid_until.",
                self.valid_until
            ));
        }
        if self.hosts.is_empty() {
            return Err("hosts is empty: name each host that may be tested".into());
        }
        for host in &mut self.hosts {
            // Each host by name: a pattern would let a run reach a host nobody agreed to.
            let named = host_of(&format!("https://{host}/")).filter(|h| h.eq_ignore_ascii_case(host));
            *host = named.ok_or_else(|| format!("hosts: {host:?} is not a host name. Name each host, such as app.example.com, with no pattern, path or port."))?;
        }
        if self.rate.is_some_and(|r| r == 0 || r > MAX_RATE) {
            return Err(format!("rate: choose 1 to {MAX_RATE} requests a second for a site that is not this machine"));
        }
        Ok(self)
    }

    pub fn rate(&self) -> u32 {
        self.rate.unwrap_or(RATE)
    }

    /// The permission in one line, as every report made under it says it.
    pub fn line(&self) -> String {
        let reference = self.reference.as_ref().map(|r| format!(" ({r})")).unwrap_or_default();
        format!(
            "Authorised by {}{reference}, until {}. In scope: {}. At most {} requests a second, {}.",
            self.authorized_by.trim(),
            self.valid_until,
            self.hosts.join(", "),
            self.rate(),
            if self.write { "changes to data allowed" } else { "reads only" }
        )
    }
}

/// Whether a host may be attacked. `None`: it is this machine, or the test host `--allow-host`
/// names. A scope: it is a host the scope file names, to be attacked at the scope's pace.
pub fn leave<'a>(
    host: &str,
    allow_host: Option<&str>,
    scope: Option<&'a Scope>,
    what: &str,
) -> Result<Option<&'a Scope>> {
    if is_local(host) {
        return Ok(None);
    }
    if let Some(scope) = scope {
        return if scope.hosts.iter().any(|h| h == host) {
            Ok(Some(scope))
        } else {
            Err(format!("refusing {host}: it is not in the scope file, which names {}.", scope.hosts.join(", ")))
        };
    }
    if allow_host.map(str::to_ascii_lowercase).as_deref() == Some(host) {
        return Ok(None);
    }
    Err(format!(
        "refusing {host}: {what}. Pass --allow-host {host} only for a test environment you own. For a live site \
         you have permission to test, pass --scope FILE: a file that names the host, who gave the permission and \
         until when."
    ))
}

/// A run that changes data, against a host in scope, needs the scope to allow it.
pub fn may_write(scope: Option<&Scope>, writes: bool) -> Result<()> {
    match scope {
        Some(s) if writes && !s.write => Err("the scope file allows reads only. If the permission covers changing \
                                              data, set write = true in it."
            .into()),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(text: &str) -> Result<Scope> {
        toml::from_str::<Scope>(text).map_err(|e| e.message().to_string())?.checked("2026-12-01")
    }

    const GOOD: &str = "authorized_by = 'Jane Doe, CTO'\nvalid_until = '2026-12-31'\nhosts = ['App.Example.com']\n";

    #[test]
    fn a_scope_names_who_allowed_what_and_until_when() {
        let s = scope(GOOD).unwrap();
        assert_eq!(s.hosts, ["app.example.com"]);
        assert_eq!(
            s.line(),
            "Authorised by Jane Doe, CTO, until 2026-12-31. In scope: app.example.com. At most 10 requests a second, reads only."
        );
        for (text, why) in [
            ("authorized_by = ' '\nvalid_until = '2026-12-31'\nhosts = ['a.example.com']", "authorized_by is empty"),
            ("authorized_by = 'J'\nvalid_until = '2026-11-30'\nhosts = ['a.example.com']", "ended on 2026-11-30"),
            ("authorized_by = 'J'\nvalid_until = 'next week'\nhosts = ['a.example.com']", "as 2026-12-31"),
            ("authorized_by = 'J'\nvalid_until = '2026-12-31'\nhosts = []", "hosts is empty"),
            ("authorized_by = 'J'\nvalid_until = '2026-12-31'\nhosts = ['*.example.com']", "is not a host name"),
            ("authorized_by = 'J'\nvalid_until = '2026-12-31'\nhosts = ['a.example.com/admin']", "is not a host name"),
            ("authorized_by = 'J'\nvalid_until = '2026-12-31'\nhosts = ['a.example.com:8443']", "is not a host name"),
            ("authorized_by = 'J'\nvalid_until = '2026-12-31'\nhosts = ['a.example.com']\nrate = 500", "1 to 50"),
            ("authorized_by = 'J'\nvalid_until = '2026-12-31'\nhosts = ['a.example.com']\nhost = 'x'", "unknown field"),
            ("valid_until = '2026-12-31'\nhosts = ['a.example.com']", "missing field"),
        ] {
            let err = scope(text).unwrap_err();
            assert!(err.contains(why), "{text:?} gave {err:?}");
        }
    }

    #[test]
    fn only_this_machine_a_named_test_host_or_a_host_in_scope_is_attacked() {
        let s = scope(GOOD).unwrap();
        let what = "this sends attack requests";
        assert!(leave("localhost", None, None, what).unwrap().is_none());
        assert!(leave("staging.example.com", Some("Staging.example.com"), None, what).unwrap().is_none());
        assert_eq!(leave("app.example.com", None, Some(&s), what).unwrap().map(Scope::rate), Some(10));
        let err = leave("app.example.com", None, None, what).unwrap_err();
        assert!(err.contains("--scope FILE") && err.contains("--allow-host app.example.com"), "{err}");
        // With a scope file, the file decides: --allow-host does not add a host to it.
        let err = leave("other.example.com", Some("other.example.com"), Some(&s), what).unwrap_err();
        assert!(err.contains("not in the scope file, which names app.example.com"), "{err}");
        assert!(may_write(Some(&s), false).is_ok() && may_write(None, true).is_ok());
        assert!(may_write(Some(&s), true).unwrap_err().contains("reads only"));
    }
}
