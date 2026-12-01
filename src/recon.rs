//! `bughunt recon`: the hosts a domain has, from the public logs of the certificates issued for
//! it, and which of them answer to a name today. It asks the certificate log search and the name
//! servers, never the hosts themselves: a host found here is tested only once a scope file names it.

use crate::api::{host_of, is_local};
use crate::finding::Report;
use crate::tools::{self, cut};
use crate::{Ctx, Result};
use std::collections::BTreeSet;
use std::fs;
use std::net::{IpAddr, ToSocketAddrs};
use std::process::{Command, Stdio};

/// The most names looked up: a domain with more is listed in full in the saved file, unresolved.
const MOST: usize = 400;

#[derive(clap::Args)]
pub struct Args {
    /// The domain to look up, such as example.com
    pub domain: String,
}

pub fn run(a: &Args, ctx: &Ctx) -> Result<Report> {
    let domain = a.domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let named = host_of(&format!("https://{domain}/")).filter(|h| *h == domain && h.contains('.') && !is_local(h));
    if named.is_none() || domain.parse::<IpAddr>().is_ok() {
        return Err(format!("{:?} is not a domain: give one such as example.com", a.domain));
    }
    tools::need("curl")?;
    let out = ctx.out_dir.join(format!("recon-{domain}"));
    fs::create_dir_all(&out).map_err(|e| format!("could not create {}: {e}", out.display()))?;
    let mut report = Report::new("recon", domain.clone(), out.display().to_string());

    let (source, answer) = certificates(&domain)?;
    let _ = fs::write(out.join("certificates.json"), &answer);
    let all = names(&answer, &domain);
    let for_any_name = answer.contains(&format!("*.{domain}"));
    fs::write(out.join("hosts.txt"), all.iter().map(|n| format!("{n}\n")).collect::<String>())
        .map_err(|e| format!("could not write the host list: {e}"))?;

    report.open("recon", &format!("Hosts of {domain}"));
    report.say(format!("{} names in the certificates issued for {domain} ({source})", all.len()));
    if for_any_name {
        report.say(format!(
            "a certificate for every name under {domain} exists (*.{domain}): a host served under it is not listed here"
        ));
    }
    if all.len() > MOST {
        report.say(format!("only the first {MOST} were looked up; all are in {}", out.join("hosts.txt").display()));
    }
    // A domain that answers for any name at all makes "it resolves" mean nothing.
    let any = !resolve(&format!("bughunt-{}.{domain}", &tools::fingerprint(&[&domain, "any"])[..10])).is_empty();
    if any {
        report.say("the domain answers for any name, so a name that resolves may not be a real host");
    }
    let scope: BTreeSet<&str> = ctx.scope.iter().flat_map(|s| s.hosts.iter().map(String::as_str)).collect();
    let (mut live, mut gone) = (Vec::new(), Vec::new());
    for name in all.iter().take(MOST) {
        let at = resolve(name);
        if at.is_empty() {
            gone.push(name.as_str());
            continue;
        }
        let mut notes = Vec::new();
        if at.iter().any(inside) {
            notes.push("an address inside a private network, published to everyone");
        }
        if scope.contains(name.as_str()) {
            notes.push("in the scope file");
        }
        let shown: Vec<String> = at.iter().take(3).map(IpAddr::to_string).collect();
        let notes = if notes.is_empty() { String::new() } else { format!("  ({})", notes.join("; ")) };
        live.push(format!("  {name}  {}{notes}", shown.join(", ")));
    }
    report.say(format!("{} answer to a name today, {} do not", live.len(), gone.len()));
    live.into_iter().for_each(|l| report.say(l));
    if !gone.is_empty() {
        let more = if gone.len() > 30 { format!(" and {} more", gone.len() - 30) } else { String::new() };
        report
            .say(format!("no longer resolve: {}{more}", gone.iter().take(30).copied().collect::<Vec<_>>().join(", ")));
    }
    report.say(
        "nothing was sent to these hosts. To test one you own or have permission to test, name it in a scope file."
            .to_string(),
    );
    Ok(report)
}

/// The certificate log search's answer for the domain: from crt.sh, else from Cert Spotter.
fn certificates(domain: &str) -> Result<(&'static str, String)> {
    let sources = [
        ("crt.sh", format!("https://crt.sh/?q=%25.{domain}&output=json")),
        (
            "Cert Spotter",
            format!(
                "https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names"
            ),
        ),
    ];
    let mut why = String::new();
    for (source, url) in sources {
        let got = Command::new("curl")
            .args(["-sS", "--fail", "--max-time", "90", "--max-filesize", "50000000", "--"])
            .arg(&url)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("could not start curl: {e}"))?;
        let body = String::from_utf8_lossy(&got.stdout).into_owned();
        if got.status.success() && body.trim_start().starts_with('[') {
            return Ok((source, body));
        }
        why = format!("{source}: {}", cut(String::from_utf8_lossy(&got.stderr).trim(), 160));
    }
    Err(format!("the certificate logs could not be searched ({why}). Try again in a few minutes."))
}

/// The host names under the domain in a certificate log answer, whatever else it holds. The
/// answer comes from the internet: only a plain name under the domain is kept.
pub fn names(answer: &str, domain: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let rows: Vec<serde_json::Value> = serde_json::from_str(answer).unwrap_or_default();
    let under = format!(".{domain}");
    for row in &rows {
        // crt.sh: one string, names on separate lines. Cert Spotter: a list of names.
        let listed = row["dns_names"].as_array().into_iter().flatten().filter_map(|n| n.as_str());
        for name in row["name_value"].as_str().into_iter().flat_map(str::lines).chain(listed) {
            let name = name.trim().trim_start_matches("*.").trim_end_matches('.').to_ascii_lowercase();
            let plain = host_of(&format!("https://{name}/")).is_some_and(|h| h == name);
            if plain && name.len() <= 253 && (name == domain || name.ends_with(&under)) {
                out.insert(name);
            }
        }
    }
    out
}

fn resolve(name: &str) -> Vec<IpAddr> {
    let mut at: Vec<IpAddr> = (name, 443).to_socket_addrs().map(|a| a.map(|s| s.ip()).collect()).unwrap_or_default();
    at.sort();
    at.dedup();
    at
}

/// An address that only means something inside a private network.
pub fn inside(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_names_under_the_domain_are_kept_from_a_certificate_log() {
        let crt = r#"[{"name_value": "app.example.com\n*.example.com\nAPI.Example.com."},
            {"name_value": "example.com"},
            {"name_value": "evil.com\napp.example.com.evil.com\nnotexample.com"},
            {"name_value": "a b.example.com\n<script>.example.com\n../x.example.com"},
            {"name_value": 7}, "not a row", {"dns_names": ["mail.example.com", "*.staging.example.com", 3]}]"#;
        let got: Vec<String> = names(crt, "example.com").into_iter().collect();
        assert_eq!(
            got,
            ["api.example.com", "app.example.com", "example.com", "mail.example.com", "staging.example.com"]
        );
        assert!(names("not json", "example.com").is_empty());
        assert!(names("{\"name_value\": \"app.example.com\"}", "example.com").is_empty());
    }

    #[test]
    fn an_address_inside_a_private_network_is_told_apart() {
        for ip in ["10.0.0.5", "192.168.1.1", "172.16.9.9", "127.0.0.1", "169.254.169.254", "fd00::1", "::1"] {
            assert!(inside(&ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "104.21.60.57", "2606:4700::1"] {
            assert!(!inside(&ip.parse().unwrap()), "{ip}");
        }
    }
}
