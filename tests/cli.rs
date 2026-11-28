//! The real binary, run against stand-ins for the outside tools. Nothing here touches the network,
//! the real scanner, or anything outside one temporary folder.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};

const TOKEN: &str = "s3cr3t-test-token";

const FAKE_OPENGREP: &str = r#"#!/bin/sh
out=""; last=""
while [ $# -gt 0 ]; do
  if [ "$1" = "-o" ]; then out=$2; fi
  last=$1; shift
done
cat > "$out" <<EOF
{"results":[
 {"check_id":"x.opengrep-rules.ruby.rails.security.sql-injection","path":"$last/app/order.rb","start":{"line":2},
  "extra":{"message":"Built from user input","severity":"ERROR","lines":""}},
 {"check_id":"x.opengrep-rules.javascript.lang.security.eval","path":"$last/scripts/build.js","start":{"line":1},
  "extra":{"message":"eval","severity":"ERROR","lines":"eval(x)"}}
],"errors":[],"paths":{"scanned":["$last/app/order.rb","$last/scripts/build.js"]}}
EOF
"#;

const FAKE_UVX: &str = r#"#!/bin/sh
dir=$(dirname "$0")/..
printf '%s\n' "$@" > "$dir/argv.txt"
printf '%s' "$BUGHUNT_TOKEN" > "$dir/env.txt"
junit=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--report-junit-path" ]; then junit=$2; fi
  shift
done
cat > "$junit" <<'EOF'
<testsuites><testsuite name="s"><testcase name="GET /api/orders"><failure message="ST101">1. Test Case ID: a1

- ST101 Server error

[500] Internal Server Error:

    `boom`

Reproduce with:

    curl -X GET http://localhost:3000/api/orders
</failure></testcase><testcase name="GET /api/health"/></testsuite></testsuites>
EOF
echo "Test cases:"
echo "  16 generated, 15 passed"
"#;

struct Sandbox {
    root: PathBuf,
}

impl Sandbox {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("bughunt-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for dir in ["bin", "rules/ruby", "repo/app", "repo/scripts"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        let s = Sandbox { root: root.canonicalize().unwrap() };
        s.write("repo/app/order.rb", "class Order\n  Order.where(\"id = #{params[:id]}\")\nend\n");
        s.write("repo/scripts/build.js", "eval(x)\n");
        s.write("spec.json", "{}");
        s
    }

    fn write(&self, path: &str, body: &str) {
        fs::write(self.root.join(path), body).unwrap();
    }

    fn read(&self, path: &str) -> String {
        fs::read_to_string(self.root.join(path)).unwrap_or_default()
    }

    fn tool(&self, name: &str, script: &str) {
        let path = self.root.join("bin").join(name);
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn bughunt(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_bughunt"))
            .args(args)
            .current_dir(&self.root)
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", self.root.join("bin").display()))
            .env("HOME", &self.root)
            .env("BUGHUNT_RULES", self.root.join("rules"))
            .env("BUGHUNT_OUT", self.root.join("out"))
            .output()
            .unwrap()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap()
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn scan_lists_what_is_worth_reading_and_exits_1() {
    let s = Sandbox::new("scan");
    s.tool("opengrep", FAKE_OPENGREP);
    let o = s.bughunt(&["scan", "repo"]);
    let text = out(&o);
    assert_eq!(code(&o), 1, "{text}{}", err(&o));
    assert!(text.contains("2 raw flags in 2 files; 1 worth reading (1 from high-confidence rules)"), "{text}");
    assert!(
        text.contains("left out: 0 style or housekeeping, 1 in files that are not shipped, 0 already reviewed"),
        "{text}"
    );
    // The scanner gave no code line, so it was read from the file.
    assert!(text.contains("HIGH sql-injection"), "{text}");
    assert!(text.contains("app/order.rb:2  | Order.where(\"id = #{params[:id]}\")"), "{text}");
    assert!(!text.contains("build.js"), "{text}");

    let all = out(&s.bughunt(&["scan", "repo", "--all"]));
    assert!(all.contains("scripts/build.js:1"), "{all}");
}

#[test]
fn a_reviewed_finding_is_not_reported_again_but_a_new_one_is() {
    let s = Sandbox::new("baseline");
    s.tool("opengrep", FAKE_OPENGREP);
    let o = s.bughunt(&["scan", "repo", "--update-baseline"]);
    assert_eq!(code(&o), 2, "a baseline needs a place to go");

    let o = s.bughunt(&["scan", "repo", "--baseline", "known.json", "--update-baseline"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(s.read("known.json").contains("\"fingerprints\""));

    let o = s.bughunt(&["scan", "repo", "--baseline", "known.json"]);
    assert_eq!(code(&o), 0, "{}", out(&o));
    assert!(out(&o).contains("1 already reviewed"), "{}", out(&o));

    // The same rule on changed code is a new finding.
    s.write("repo/app/order.rb", "class Order\n  Order.where(\"name = #{params[:name]}\")\nend\n");
    let o = s.bughunt(&["scan", "repo", "--baseline", "known.json"]);
    assert_eq!(code(&o), 1, "{}", out(&o));

    // The baseline can live in the repo's own settings.
    s.write("repo/bughunt.toml", "[scan]\nbaseline = \"known.json\"\n");
    s.write("repo/known.json", &s.read("known.json"));
    s.write("repo/app/order.rb", "class Order\n  Order.where(\"id = #{params[:id]}\")\nend\n");
    assert_eq!(code(&s.bughunt(&["scan", "repo"])), 0);
}

#[test]
fn a_report_for_machines_goes_to_a_file() {
    let s = Sandbox::new("sarif");
    s.tool("opengrep", FAKE_OPENGREP);
    let o = s.bughunt(&["scan", "repo", "--format", "sarif", "--output", "report.sarif"]);
    assert_eq!(code(&o), 1, "{}", err(&o));
    assert_eq!(out(&o), "");
    let sarif = s.read("report.sarif");
    assert!(sarif.contains("\"version\": \"2.1.0\"") && sarif.contains("\"uri\": \"app/order.rb\""), "{sarif}");

    let o = s.bughunt(&["scan", "repo", "--format", "json"]);
    assert!(out(&o).contains("\"rule\": \"ruby.rails.security.sql-injection\""), "{}", out(&o));
}

#[test]
fn scanning_a_branch_reads_a_clean_export_of_it() {
    let s = Sandbox::new("ref");
    s.tool("opengrep", FAKE_OPENGREP);
    let git = |args: &[&str]| {
        let ok = Command::new("git")
            .arg("-C")
            .arg(s.root.join("repo"))
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"])
            .args(args)
            .output()
            .unwrap();
        assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));
    };
    git(&["init", "-q"]);
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "first"]);
    s.write("repo/untracked.env", "left on disk, never committed");

    let o = s.bughunt(&["scan", "repo", "--ref", "HEAD"]);
    assert_eq!(code(&o), 1, "{}{}", out(&o), err(&o));
    assert!(out(&o).contains("app/order.rb:2"), "{}", out(&o));
    assert!(s.root.join("out/repo/src/app/order.rb").is_file());
    assert!(!s.root.join("out/repo/src/untracked.env").exists());

    let o = s.bughunt(&["scan", "repo", "--ref=--output=x"]);
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("is not a branch or commit"), "{}", err(&o));
}

#[test]
fn what_cannot_run_says_why_and_exits_2() {
    let s = Sandbox::new("errors");
    let o = s.bughunt(&["scan", "repo"]);
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("opengrep is not installed"), "{}", err(&o));

    s.tool("opengrep", FAKE_OPENGREP);
    assert_eq!(code(&s.bughunt(&["scan", "no-such-folder"])), 2);

    s.write("repo/bughunt.toml", "[scan]\nignore_rule = []\n");
    let o = s.bughunt(&["scan", "repo"]);
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("bughunt.toml") && err(&o).contains("ignore_rule"), "{}", err(&o));

    // A repo's own settings cannot make bughunt write outside the repo.
    s.write("repo/bughunt.toml", "[scan]\nbaseline = \"../escaped.json\"\n");
    let o = s.bughunt(&["scan", "repo", "--update-baseline"]);
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("inside the repo"), "{}", err(&o));
    assert!(!s.root.join("escaped.json").exists());
    s.write("outside.txt", "mine");
    std::os::unix::fs::symlink(s.root.join("outside.txt"), s.root.join("repo/known.json")).unwrap();
    std::os::unix::fs::symlink(&s.root, s.root.join("repo/up")).unwrap();
    for named in ["known.json", "up/outside.txt"] {
        s.write("repo/bughunt.toml", &format!("[scan]\nbaseline = \"{named}\"\n"));
        let o = s.bughunt(&["scan", "repo", "--update-baseline"]);
        assert_eq!(code(&o), 2, "{named}");
        assert!(err(&o).contains("inside the repo"), "{named}: {}", err(&o));
    }
    assert_eq!(s.read("outside.txt"), "mine");

    s.tool("opengrep", "#!/bin/sh\necho 'rules could not be parsed' >&2\nexit 2\n");
    s.write("repo/bughunt.toml", "");
    let o = s.bughunt(&["scan", "repo"]);
    assert_eq!(code(&o), 2);
    assert!(err(&o).contains("the scan produced nothing"), "{}", err(&o));
}

#[test]
fn the_api_layer_refuses_another_host_before_running_anything() {
    let s = Sandbox::new("host");
    s.tool("uvx", FAKE_UVX);
    for url in ["https://example.com", "http://localhost:80@example.com/", "http://localhost.example.com:3000"] {
        let o = s.bughunt(&["api", "--url", url, "--spec", "spec.json"]);
        assert_eq!(code(&o), 2, "{url}");
        assert!(err(&o).contains("refusing"), "{url}: {}", err(&o));
    }
    assert_eq!(s.read("argv.txt"), "", "nothing was run");

    let o = s.bughunt(&[
        "api",
        "--url",
        "https://staging.example.com",
        "--spec",
        "spec.json",
        "--allow-host",
        "staging.example.com",
    ]);
    assert_eq!(code(&o), 1, "{}", err(&o));
}

#[test]
fn the_api_layer_reports_a_crash_and_keeps_the_token_off_the_command_line() {
    let s = Sandbox::new("api");
    s.tool("uvx", FAKE_UVX);
    s.write("token", &format!("{TOKEN}\n"));
    let o = s.bughunt(&["api", "--url", "http://localhost:3000", "--spec", "spec.json", "--token-file", "token"]);
    let text = out(&o);
    assert_eq!(code(&o), 1, "{text}{}", err(&o));
    assert!(text.contains("2 operations tested with 16 requests"), "{text}");
    assert!(text.contains("HIGH server-error"), "{text}");
    assert!(text.contains("GET /api/orders  | [500] Internal Server Error"), "{text}");
    assert!(text.contains("curl -X GET http://localhost:3000/api/orders"), "{text}");

    let argv = s.read("argv.txt");
    assert!(!argv.contains(TOKEN), "{argv}");
    assert_eq!(s.read("env.txt"), TOKEN);
    assert!(!s.read("out/api-localhost/schemathesis.toml").contains(TOKEN));
    // Read-only unless asked.
    assert!(argv.contains("--include-method\nGET\n"), "{argv}");
    let o = s.bughunt(&[
        "api",
        "--url",
        "http://localhost:3000",
        "--spec",
        "spec.json",
        "--write",
        "--",
        "--rate-limit",
        "400/m",
    ]);
    assert_eq!(code(&o), 1);
    let argv = s.read("argv.txt");
    assert!(!argv.contains("--include-method") && argv.ends_with("--rate-limit\n400/m\n"), "{argv}");
}

#[test]
fn a_repo_with_no_fuzz_targets_is_not_a_failure() {
    let s = Sandbox::new("fuzz");
    let o = s.bughunt(&["fuzz", "repo"]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(out(&o).contains("no fuzz targets found"), "{}", out(&o));
}
